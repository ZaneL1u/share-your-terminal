# TUI / 平台原型表面契约

模式：Operate。用户要观察当前协助、理解流量、随时停止；平台管理员只看脱敏运行状态。所有数据标记合成，界面不冒充实际 SSH 服务。

## Direction contract

THESIS: 观察与控制权限分开；被控端看操作，后台只看运行状态。

OWN-WORLD: 用户指定深色 btop 式终端与浅色后台；克制的绿/青状态色、精确单线边框、数据等宽字体、原生系统中文字体。

STORY: 先确认谁在连接、看到本会话流量，再查看命令或文件；停止操作始终可见。

FIRST VIEWPORT: 终端上方状态与指标，下方左命令右文件；后台左导航、右侧在线列表，任何视口无连接命令入口。

FORM: 明确用户约束覆盖开放方向的 seed 98461e5e；具体选择为深色终端监视器与浅色操作表格。原型代码驱动，不保存未确认的工作流偏好。

FINISH: unreviewed and undocumented is unfinished; this build ends with the finish review, the verdict, DESIGN.md, and every shipping raster carrying its provenance

## 验收

- 桌面 1440×1000、窄屏 390×844；窄屏双栏按阅读顺序堆叠。
- 2 秒模拟指标、命令展开/折叠、文件筛选、停止/重开演示、后台筛选/空状态/设置预览均工作。
- 被控连接信息仅本地入口；后台源码与 DOM 无 SSH 连接字符串/路由身份/用户秘密。
- 紧凑终端可以使用较小等宽数据字；后台功能文字不低于 12px。
- 所有实际远程能力未实现，预览不建立网络会话、不持久化用户输入。
