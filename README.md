# kernel-module-load-order-validator
验证 kernel module 依赖、签名和加载顺序

## 问题

机器连续重启后模块加载顺序不稳定：签名失败后依赖链仍加载替代模块、
alias 选中不兼容版本、驱动加载但设备处于 tainted 状态。本系统同时维护
期望模块图、实际加载集合和可信状态，故障后收敛回唯一可解释的组合。

## 架构（`kmodval/`）

- `metadata.py` — 解析真实模块元数据：`modules.dep` / `modules.alias` /
  `modules.builtin`，并用 `modinfo` 惰性补全 vermagic、签名、license。
- `graph.py` — 期望模块图：目标集合的依赖闭包，Kahn 拓扑排序 + 字典序
  决胜，保证顺序唯一且每个节点都有可解释的加入理由；检测依赖环。
- `trust.py` — 信任策略（STRICT / DISTRO / PERMISSIVE）与 taint 记账；
  未被策略声明为预期的 taint 计入"意外 taint"。
- `resolver.py` — alias 解析只做兼容性筛选（vermagic 必须匹配运行内
  核），确定性选择，绝不发明替代模块；不兼容候选带理由拒绝。
- `reconciler.py` — 期望 vs 实际的确定性恢复计划：意外模块按逆拓扑序
  卸载，缺失模块按拓扑序加载，被阻断链保持缺席并附带原因。
- `state.py` — 依赖状态原子化持久化（tmp + rename），按内核版本和元
  数据指纹校验，过期状态拒绝恢复。
- `boot.py` — 引导编排：按唯一顺序加载、加载前验证签名；签名失败 /
  init 崩溃时阻断整条依赖链，不加载替代模块；`recover()` 在重启后恢
  复簿记状态（顺序、信任决定、taint），实际加载经 `boot()` 重新验证。

## 使用

```sh
python3 -m kmodval validate --limit 30          # 对真实元数据做干净启动验证
python3 -m kmodval show-order kvm_intel kvm_amd # 打印唯一顺序及每个模块的理由
python3 -m kmodval simulate-boot kvm_intel msr --boots 6 \
    --fault-kind signature --fault-module kvm --fault-boot 2
```

## 验收（`tests/`，36 个用例）

验收在真实模块元数据（`/lib/modules/$(uname -r)`）和反复启动 + 故障
注入场景中探测，而非静态依赖列表：

- 错误模块加载与意外 taint 为零：每次启动（含签名失败、init 崩溃故
  障）都断言 `erroneous_loads == []` 且 `unexpected_taints == []`。
- 故障恢复后启动 ≤ 10 秒：恢复 + 收敛加载的耗时逐次断言。
- 依赖解析开销 ≤ 正常启动 20%：400 模块合成图上测量
  `resolve_ms / load_ms`。
- 依赖状态随重启完整恢复：重启后期望顺序、信任决定、taint 掩码与
  持久化快照逐项相等，加载收敛到相同组合。

```sh
python3 -m unittest discover -s tests -v
```
