# GPU Check 界面说明

界面按“检查报告”设计，首屏回答三个问题：现在有没有异常、具体是什么、结论覆盖到哪里。没有健康评分、百分比健康度或“安全”结论。

## 代码结构

| 文件 | 职责 |
| --- | --- |
| `MainActivity` | 生命周期、约 250 ms 一次的轮询、启停服务、页面切换与旋转恢复 |
| `UiReport` | 把报告 JSON 解析成不可变模型：阶段、检测组、覆盖计数、合并排序后的发现；不含界面文字 |
| `UiText` | 模型到中文文案，全部取自 `strings.xml` |
| `UiTheme` / `UiKit` / `UiGlyph` / `UiMeter` | 颜色与尺寸、视图工厂、状态图形、CPU 条 |
| `UiShell` | 导航（底栏或侧栏）、常驻启停按钮、系统栏边距 |
| `UiOverviewPage` / `UiChecksPage` / `UiProcessesPage` / `UiEvidencePage` | 四个页面 |
| `UiDetails` / `EvidenceSheet` | 详情内容与底部面板、原始 JSON 查看 |

## 页面

| 页面 | 内容 |
| --- | --- |
| 总览 | 结论横幅（含覆盖计数）、按级别排序的“需要关注”、各组覆盖表、实时指标、全局 GPU 与图层状态 |
| 检测 | 四个检测组的全部检测项；按 命中 / 受限 / 全部 筛选；点开看命中项、常见误报、报告章节与证据 |
| 进程 | CPU 前 10：PID、UID（厂商来源另行标注）、风险、AVC 域、启停关联与 cgroup 线索 |
| 证据 | 会话信息、采样限制、各采样通道、完整原始 JSON |

“受限”筛选同时包含 LIMITED、UNSUPPORTED 和 ERROR。没有当前结果的检测组（检测中、失败、已过期、已停止、报告中缺失）在任何筛选下都会显示。

## 结论与排序

发现按 告警 > 可疑 > 提示 > 信息 排序。信息级命中会列出，但不计入横幅数量。

| 信号 | 级别 |
| --- | --- |
| 外挂悬浮窗、环境异常、高风险进程、确认使用gpu悬浮窗、疑似后台悬浮窗 | 告警（红色） |
| 检测组 `HIT` | 按 `severity`：HIGH 告警、MEDIUM 可疑、LOW 提示、INFO 信息 |
| 待观察 root 进程、高风险线索 | 可疑 |
| cgroup 路径异常 | 提示。根 cgroup 中的正常进程也可能没有独立路径，真机上会命中 init 等系统进程 |

没有发现时的横幅取决于覆盖情况：

| 情况 | 横幅 |
| --- | --- |
| 四组均有结果，且至少一项完成 | 未发现异常 |
| 部分组仍在检测或没有当前结果 | 已完成部分未发现异常 |
| 首轮均未返回 | 正在进行首轮检测 |
| 没有任何检测项完成 | 未取得可用结论 |
| 报告没有 `guard` | 检测组结果缺失 |

“未发现异常”始终同时显示完成、受限、不可用、失败的数量。`CLEAR` 写作“未命中”，图形是空心圆，不用对勾。未识别的检测状态按失败处理，不会当成未命中。

## 会话状态

| 状态 | 显示 |
| --- | --- |
| 待机 | 尚未开始检测，说明各组范围 |
| 建立基线 | 正在建立基线；已返回的检测组照常显示 |
| 会话错误 | 检测已中断，附原因，按钮回到“开始检测” |
| 报告无法解析 | 采集结果异常，清空上一帧的全部数值、发现和进程，会话继续 |

离开界面即停止会话并清空结果。旋转屏幕不停止会话，并保留所选页面、筛选和各页滚动位置。GPU 频率提示在界面侧独立检查有效期，没有新报告也会按时消失。

## 视觉规则

- 中性底色加一种强调色。红、琥珀只用于状态，并始终配合文字和不同形状的图形。
- 颜色定义在 `values/colors.xml` 与 `values-night/colors.xml`，深浅色跟随系统。文字与各底色的对比度均不低于 5.4:1。
- 触控区域至少 48dp；数字使用等宽数字；标题标记为 TalkBack 标题，装饰图形不参与朗读。
- 字体放大到 1.3 倍以上时并排内容改为上下排列；1.5 倍以上或窗口较矮时，页面标题随内容滚动。
- 窗口宽度达到 600dp 或高度不足 480dp 时用侧栏导航；宽度达到 720dp 时总览分两栏。矮窗口的侧栏只保留按钮，会话状态见“证据”。
- 没有持续动画、装饰渐变或示意性数据。

## 性能

真实报告约 1.2 MB，每秒发布多次。`MainActivity` 只在报告对象变化时解析，解析在单独线程完成，已结束会话的结果会被丢弃。页面复用行视图，只更新变化的文字，内容不变时不触发布局。

CPH2415 上用一份 128 万字符的真实报告实测：解析约 67–95 ms（后台线程），四页绑定约 1–3 ms（主线程）。

## 测试约定

其他测试通过反射使用 `MainActivity` 的以下成员，改名会使它们失败：

`currentReport`、`processList`、`startButton`、`pageTabs`、`selectedPage`、`refreshActive`、`oemProcessStatus`、`environmentCard`、`environmentSummary`、`RED`、`updateEnvironmentStatus()`、`renderProcesses()`、`processUidLabel()`、`cpuLeaders()`、`MAX_DISPLAYED_PROCESSES`。

### 界面回归

`DashboardUiInstrumentation` 使用合成报告检查界面，不启动 `MonitorService`，不能证明任何检测在设备上有效。深色、字体、密度只在被测 Activity 内覆盖，不修改设备设置。屏幕须已解锁。

```sh
./gradlew :app:assembleDebug :app:assembleDebugAndroidTest \
  -PgpuCheckTestRunner=com.gpucheck.app.DashboardUiInstrumentation
adb install -r -t app/build/outputs/apk/debug/app-debug.apk
adb install -r -t app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk
adb shell am instrument -w -r com.gpucheck.app.test/com.gpucheck.app.DashboardUiInstrumentation
adb pull /sdcard/Android/data/com.gpucheck.app/files/ui-smoke ./ui-smoke
```

| 参数 | 作用 |
| --- | --- |
| `-e only light,dark` | 只运行指定场景：`idle`、`light`、`dark`、`large`、`tablet`、`rotation` |
| `-e screenshots false` | 不截图 |
| `-e replay 文件名` | 另外载入应用外部文件目录中的一份真实报告，检查布局并记录解析和绑定耗时 |

覆盖内容：解析与排序规则、每种检测状态和组状态、三种筛选、缺失 `guard`、无法解析的报告、会话错误、频率提示过期、旧值清空、行复用与滚动保持、触控尺寸、旋转恢复。截图文件名以 `ui-fixture` 结尾。

真实会话中的界面与报告一致性由 `ServiceDeviceInstrumentation` 检查。
