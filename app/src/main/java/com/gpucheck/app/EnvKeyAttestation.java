package com.gpucheck.app;

import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.os.Build;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.SignatureException;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;
import java.util.Date;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

/**
 * Requests one hardware attestation per process and keeps the result. The slow Keystore call runs on its own thread, so
 * a hanging Keystore can only delay a round by the wait limit; a later round picks up a late result.
 */
final class EnvKeyAttestation {
    private static final String ALIAS = "gpucheck_env_attestation_tmp";
    private static final CountDownLatch DONE = new CountDownLatch(1);
    private static boolean started;
    private static volatile Result result;

    static final class Result {
        EnvPolicy.AttestationFacts facts;
        Throwable failure;
        boolean keyDeleted;
        int chainLength;
        boolean expired, extraExtension;
        Boolean bootHashMatches;
        long durationMs;
    }

    /** null if the result is not available within the limit. */
    static Result await(EnvSystem system, long limitMs) throws InterruptedException {
        synchronized (EnvKeyAttestation.class) {
            if (!started) {
                started = true;
                Thread worker = new Thread(() -> {
                    long begin = System.nanoTime();
                    Result value = new Result();
                    try { collect(system, value); }
                    catch (Exception | LinkageError error) { value.failure = error; }
                    value.keyDeleted = deleteKey();
                    value.durationMs = (System.nanoTime() - begin) / 1000000;
                    result = value;
                    DONE.countDown();
                }, "guard-attestation");
                worker.setDaemon(true);
                worker.start();
            }
        }
        DONE.await(limitMs, TimeUnit.MILLISECONDS);
        return result;
    }

    private static boolean deleteKey() {
        try {
            KeyStore store = KeyStore.getInstance("AndroidKeyStore");
            store.load(null);
            store.deleteEntry(ALIAS);
            return !store.containsAlias(ALIAS);
        } catch (Exception error) { return false; }
    }

    private static void generate(byte[] challenge, boolean rsa) throws Exception {
        KeyGenParameterSpec.Builder spec = new KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN)
                .setDigests(KeyProperties.DIGEST_SHA256).setAttestationChallenge(challenge);
        if (rsa) spec.setKeySize(2048).setSignaturePaddings(KeyProperties.SIGNATURE_PADDING_RSA_PKCS1);
        else spec.setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"));
        KeyPairGenerator generator = KeyPairGenerator.getInstance(rsa ? "RSA" : "EC", "AndroidKeyStore");
        generator.initialize(spec.build());
        generator.generateKeyPair();
    }

    /** Short cause for the report: exception type, plus the public Keystore error code where Android offers one. */
    static String describe(Throwable failure) {
        for (Throwable cause = failure; cause != null; cause = cause.getCause())
            if (Build.VERSION.SDK_INT >= 33 && cause instanceof android.security.KeyStoreException)
                return "KeyStoreException " + ((android.security.KeyStoreException) cause).getNumericErrorCode();
        return failure == null ? "" : failure.getClass().getSimpleName();
    }

    private static void collect(EnvSystem system, Result out) throws Exception {
        deleteKey();  // The alias is fixed so that a key left by a killed process is removed here.
        byte[] challenge = new byte[32];
        new SecureRandom().nextBytes(challenge);
        boolean rsa = false;
        try { generate(challenge, false); }
        catch (java.security.ProviderException noEcAttestationKey) {  // Batch keys are provisioned per algorithm.
            generate(challenge, true); rsa = true;
        }
        KeyStore store = KeyStore.getInstance("AndroidKeyStore");
        store.load(null);
        Certificate[] chain = store.getCertificateChain(ALIAS);
        if (chain == null || chain.length == 0) throw new IllegalStateException("没有证书链");
        out.chainLength = chain.length;
        byte[] extension = ((X509Certificate) chain[0]).getExtensionValue(EnvAttestation.OID);
        if (extension == null) throw new UnsupportedOperationException("证书不含证明扩展");

        EnvPolicy.AttestationFacts facts = new EnvPolicy.AttestationFacts();
        facts.parsed = EnvAttestation.parse(extension);
        facts.challengeMatches = Arrays.equals(challenge, facts.parsed.challenge);
        String algorithm = rsa ? "SHA256withRSA" : "SHA256withECDSA";
        java.security.Signature signer = java.security.Signature.getInstance(algorithm);
        signer.initSign((PrivateKey) store.getKey(ALIAS, null));
        signer.update(challenge);
        byte[] signed = signer.sign();
        signer = java.security.Signature.getInstance(algorithm);
        signer.initVerify(chain[0].getPublicKey());
        signer.update(challenge);
        facts.keyMatches = signer.verify(signed);
        verifyChain(chain, facts, out);
        facts.applicationMatches = applicationMatches(system, facts.parsed);
        facts.claimsLocked = EnvPolicy.claimsLocked(system::property);
        facts.claimsUnlocked = EnvPolicy.claimsUnlocked(system::property);
        String digest = system.property("ro.boot.vbmeta.digest");
        if (facts.parsed.bootHash != null && !digest.isEmpty())
            out.bootHashMatches = digest.equalsIgnoreCase(hex(facts.parsed.bootHash));
        out.facts = facts;
    }

    static void verifyChain(Certificate[] chain, EnvPolicy.AttestationFacts facts, Result out) throws Exception {
        Date now = new Date();
        facts.chainSigned = true;
        for (int i = 0; i < chain.length; i++) {
            X509Certificate certificate = (X509Certificate) chain[i];
            // Expiry is recorded only: factory-provisioned chains do expire on genuine devices.
            out.expired |= now.after(certificate.getNotAfter());
            // An attested key could sign a forged leaf below itself; the extension must appear in the leaf alone.
            if (i > 0 && certificate.getExtensionValue(EnvAttestation.OID) != null) out.extraExtension = true;
            if (!facts.chainSigned) continue;
            try { certificate.verify(chain[Math.min(i + 1, chain.length - 1)].getPublicKey()); }
            catch (SignatureException wrong) { facts.chainSigned = false; facts.chainProblem = "第 " + (i + 1) + " 张签名不符"; }
            catch (java.security.GeneralSecurityException unsupported) {
                facts.chainSigned = false; facts.chainProblem = unsupported.getClass().getSimpleName();
            }
        }
        if (out.extraExtension) { facts.chainSigned = false; facts.chainProblem = "上级证书也含证明扩展"; }
        byte[] root = chain[chain.length - 1].getPublicKey().getEncoded();
        facts.googleRoot = EnvAttestation.GOOGLE_ROOTS.contains(hex(MessageDigest.getInstance("SHA-256").digest(root)));
    }

    @SuppressWarnings("deprecation")
    private static Boolean applicationMatches(EnvSystem system, EnvAttestation attested) throws Exception {
        if (attested.packages.isEmpty() || attested.signatureDigests.isEmpty()) return null;
        Signature[] current, history = {};
        if (Build.VERSION.SDK_INT >= 28) {
            PackageInfo info = system.packages.getPackageInfo(system.self, PackageManager.GET_SIGNING_CERTIFICATES);
            if (info.signingInfo == null) return null;
            current = info.signingInfo.getApkContentsSigners();
            if (!info.signingInfo.hasMultipleSigners()) history = info.signingInfo.getSigningCertificateHistory();
        } else current = system.packages.getPackageInfo(system.self, PackageManager.GET_SIGNATURES).signatures;
        if (current == null || current.length == 0) return null;
        boolean signature = false;
        for (Signature[] set : new Signature[][] {current, history}) if (set != null) for (Signature own : set) {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(own.toByteArray());
            for (byte[] candidate : attested.signatureDigests) signature |= Arrays.equals(digest, candidate);
        }
        return signature && attested.packages.contains(system.self);
    }

    private static String hex(byte[] bytes) {
        StringBuilder out = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) out.append(Character.forDigit(b >> 4 & 15, 16)).append(Character.forDigit(b & 15, 16));
        return out.toString();
    }
    private EnvKeyAttestation() { }
}
