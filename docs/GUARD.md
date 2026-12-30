# 反外挂检测组（guard）契约

`GuardMonitor` 在四个独立线程上调度四组检测，合并后写入报告的 `guard` 字段。所有检测以普通应用 UID 运行，Manifest 不声明权限。

| 组 | 实现 | 对象 |
| --- | --- | --- |
| `kernel` | `native/guard_kernel.cpp`（独立进程） | 驱动节点、模块、落地文件、挂载、系统调用行为 |
| `process` | `native/guard_process.cpp`（独立进程） | 用多种接口交叉查询 PID，寻找被隐藏的进程 |
| `self` | `native/guard_self.cpp` + `SelfGuardProbe` | 本应用自身进程内的注入、Hook、调试、内存访问 |
| `environment` | `EnvironmentGuardProbe` | 设备真实性、Root 管理器与工具应用、模拟器、网络、输入 |

## 数据格式

```text
guard = { schema:1, verdict, readyGroups, groupCount, summary:{total,hits,high,medium,low,info,clear,observed,limited,unsupported,error},
          groups:[ { id, title, status, inFlight, failure, observedAtMs, durationMs, checks:[Check] } ] }
Check = { id, title, state, severity, summary, hits:[{label,detail}], hitCount, evidence:{…}, caveat, ref }
```

- `status`：`CHECKING` / `READY` / `FAILED` / `STALE` / `CANCELLED`
- `verdict`：`PENDING` / `NO_HIT` / `NOTICE` / `SUSPICIOUS` / `HIGH`，取已命中检测的最高等级
- `state`：
  - `HIT`：发现异常，且该检测自己的对照测试已通过
  - `CLEAR`：声明的范围已完整查询，没有匹配；不等于“安全”
  - `OBSERVED`：只记录事实，不下结论
  - `LIMITED`：已运行，但覆盖范围或对照不完整
  - `UNSUPPORTED`：本机没有该接口，或被系统策略拦截
  - `ERROR`：检测自身失败
- `severity`：只对 `HIT` 有意义。`HIGH` 用于外挂/Root/注入的直接证据；`MEDIUM` 用于可疑但可能有正常解释；`LOW` 用于环境提示；`INFO` 不影响结论

## 规则

1. 权限拒绝、不存在、接口被拦截必须分开记录。`EACCES` 只有在“必然不存在的同目录路径返回 `ENOENT`”这一对照成立时，才能视为“存在但无权访问”。
2. 每个结论都要有正对照和负对照。对照不成立时返回 `LIMITED` 或 `UNSUPPORTED`，不能返回 `HIT` 或 `CLEAR`。
3. 时序类检测单次异常不算命中，需多轮确认。
4. `ref` 写分析报告章节，例如 `10 魔数系统调用`；`caveat` 用一句话写明常见误报。
5. 每组证据 JSON 不超过 24 KB，超出部分只留计数。
