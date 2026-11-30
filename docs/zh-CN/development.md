# 开发说明

## 11月30日预拍源码检查点

预拍功能分支现保存当前原生 MR／控制器与固定分段源码、AP／CP 接线、菜单及参数适配、资源所有权代码，以及已有审计、构建和验证工具。所需原厂固件和机身专属输入仍由本地另行提供；此次源码同步不分发固件镜像，也不在相机执行安装。

实机直接异常已确认在 `0xB0C780: STR R0,[R5,R1]`，其中 `R5=0`、`DFAR=0x5A40`。故障现场记录前，采样已见共享父关联变为 NULL，而源计数仍非零；正常结束也会清父，所以实际致因的上游写入及它与 Frame 构造的交错尚未证实。父对象引用与 S2 引用是两套计数。原 M5 回调登记及重置结果的对照收窄了后续审计范围，但不证明实机调度。独立 VM 空父保护覆盖两条写入，尚未纳入此次生产源码修正，也不是可装机修复。完整构造、RAW／ISP、正式保存和最终资源归还仍须分别验证。

11月18日OFF对齐：CP停止完成及关闭快照成功后，AP控制进入OFF，按alpha1 II原4173返回边界结束；RAW/END归还证据单独保留。一次聚焦代码序列和机主一轮手动开关/读回通过，现手测核心RAM修改8B。CP原空闲/取消/队列流程未改，RAM修改仅本进程有效，成片及完整归还仍未验收。


11月18日未发布预拍修正：补齐三个控制及25选项的model9许可，开关模型通过ELF
相对重定位addend指向已有布尔谓词，原禁止回调和拍摄条件保留。CP生命周期诊断
改用已有Frame元数据临界区0x36，避免正常try-lock竞争永久记fault1；原生drop和
reply留在锁外，非RAW资源跳过观察。零新增线程、状态分配或AP初始化挂接。
一次原DMM生命周期检查通过；USB定点更新AP/CP及全量读回通过，机主确认冷启动
画面正常及原菜单可开，实读CP为ON、binding仍待命。手动OFF回程、滚动RAW和
成片分别待验收，未替换Release或EXE。

11月17日：按用户选择，预拍运行期转接已迁到普通text的00C2F600..00C2F800，
使用外观生成器明确退役的NOP窗口。沿用原分派器及各转接，39处原生分支全部接入新位置。
此前BOOT页RWX提案被取代，构建不再添加BOOT权限记录。一个S1入口往返及其余38处
指令转接在BOOT页不可执行条件下通过；S1原服务边界为接口，其余在固定处理函数入口停止。
这不是机身RAM发布、实际启动或完整成片通过。已有固定区的早期装载另行保留。

四处原RAW kind4描述直接调用现共享已有传感器profile转接；仅各自已接纳的软件预拍Frame
使用原普通查询，S1及其他profile调用保留。增加296字节固定代码，无新增状态、线程或分配，
打包后的四处R4／R10／R5原调用通过。另用原实际几何执行原RAW描述生产，并经原Liro完整formatter保留；
IPC及类型封套仍是接口输入，缩略图、编码、原照片写入及整条拍摄完成仍未验收。

11月13日补查：此前分类已进入预拍，但原class-index仍选IMX710不支持的A001/A201描述。
现为软件接纳、type2/marker2且原能力字节为0的Frame，保留预拍分类，改用原C2普通传感器模式计算；
原硬件支持及未接纳对象保留原索引。再接一个4字节调用和12字节BOOT转接，代码增加160B，无新状态或分配。
原368B描述与24B缓存生产在原字段950的两个输入及首帧后缀执行通过；不将950擅定为用户菜单含义。
首帧离线seed保留“同步模式0／计算A000”的原警告，真实初始化仍待确认。
另核对完整Liro→MPR的RAW布局及原双输出区域共享／去重释放；元数据、DMM服务为明确接口输入，
不能据此声称原ISP／编码／写照片通过。

C2预拍入口现已补入软件分类准入：读取当前Frame自己的启用快照，并要求原type2和marker2；
IMX710原能力标志仍为0，模式表不改。之后继续原厂模式／kind判断和类别写入，选择已有专用保留描述符。
α1 II仍是队列／所有权／显示分流的主参考，已撤回的普通JPEG三处转接保持不接入。
新增一个4字节窗口，经保留寄存器／返回地址／标志位的驻留适配器转接，无新增状态、分配器、线程或通知协议。

针对新接线的代码／接口组合已执行原C2成像查询、Frame拷贝、启用快照／header绑定、SDK类型生产、
原类别和队列选择，再接同一Frame下游归还，两轮通过；寄存器／LR／SP／NZCV与普通未接纳对象通过。
控制启用、模式／context和已完成的传感器缓冲仍是接口输入；完整原生传感器、有效完整ISP／MPR输入、
原编码／照片写入及实体启动／视频／稳定性未验收。实现及主合同没有注入Frame能力字节或最终类别。
未签名研究候选不等于实体通过。

11月5日MR整合仅在构建／链接可达性方面替代下文旧的“未加入controller”描述：`cp_native_mr_runtime.c`及既有四份MR源已加入实际控制器，提供8个明确MR导出与60字节独立状态。运行时复用C2原冻结任务序列化／成员调用；ready回调只排队clear，clear执行后才从复制的缓存回复。forced保留原字节值；旧16字节请求不读byte16。参数应用保留原活动getter条件读序及`Capturing || !Precapturing`的pending清理条件。enable快照及第一生产结果仍需真实生产者绑定。原指令离线对照及既有V4／flight回归通过；队列OS／事件／最终传输为明确actor，导出调用和memcpy伴随调用不代表安装生产窗口。请求、生产、复制／清理、latch及等待循环的原调用点仍未全部接通，AP20字节发送和完整预拍摄尚未验收；ABI4与固定入口容量不变。

MR登记续接：`pc_mr_wait_register`及C2原活动getter适配通过432组完整原935b0e对照，保留同步回调及重入后再清force/age的顺序，不占用现有原完成槽。两个原A1输入生产后缀分别通过324／18组，执行真实状态getter；均要求原门控允许且MR callback已登记。此证据不代表完整参数应用或C2生产者／ready值绑定完成，controller仍未接线。

10月31日MR续接：原请求标识latch移植通过11664组原指令对照。C2 AP原调用者已经提供forced输入，但原16字节请求没有写入该值；编译的20字节包转换通过72组原A1对照，包含强制取消时的MR关闭字段。两个组件均未接线，序列化、传输及CP协调未验收。诊断输出中的同偏移7EA属于另一对象，不能据此绑定真实wait输入的生产者。用户没有SDK头文件或符号文件，继续从原固件确认字段来源。

10月31日MR续接：新增原90a314／93a420标识符就绪比较的移植与1920组原指令对照，保留FFFF哨兵、低8位与环绕区间语义。请求标识锁存90c6ae及C2原生输入／调用点仍待连接；此组件与等待组件均不在现有controller源清单，整体MR取消链尚未完成。

10月30日剩余对齐进展：合并菜单worker和旧独立可用性代码在模块ready后均保留原厂禁止结果，再叠加模块阶段条件。`audit_native_menu_conditions.py` 从两机ELF绑定并执行原条件选择器（C2 81组、A1 82组），完整反向依赖表15／16个来源已核对，共有14项按原值名比较动作相同；驱动模式仅枚举次序不同，不移除C2限制。C2独有HDR条件保留，A1条码／禁拍两个模型不在C2原命名模型中。9源ARM合并模块重新构建，真实host加载的48组OFF／ON原provider组合通过，原接收及RAW／Finished／bulk记录共存；未上机。

MR取消等待判定已移植至 `cp_native_mr_wait.c`，原A1完整helper与编译组件／C2原活动getter适配器的6912组对照通过，保留回调先执行再清理、原计数期限、16位回绕和条件读取顺序。原缓存构造／恢复／结束的486条轨迹验证了所用活动状态对应，但参数就绪值、两个pending字节的真实C2调用参数及完整reason2调度仍未接入。该组件尚未加入controller源清单，不能把单元对照称作MR接线完成；现有CP ABI4未改，原像素到文件／最终引用的连续链也未完成。

10月30日MR来源续查：`audit_native_mr_cancel.py` 验证原AP构造／run／发送前缀12组、两机共同字段3组及供体mode延后分支21组。forced输入为真时，报文是MR状态0与取消标志1；局部索引4不是报文状态。供体是否进入延后队列只检查mode1／1A，不检查forced字节，二者不能合成同一个条件。构造参数的真实触发端、预拍摄交集和reason2交付仍待核对，未改生产路径。

10月30日原厂结束分支来源核对：新增 `audit_native_end_preclean.py` 和 `audit_native_scan_request.py`。192组用例执行两机原始预清理分支及真实DisableBBOut字节写入；两条原始状态表路径证明3049→88→kind10。进一步追到原厂 `model::sequence_flicker_scan::run()` 的请求／包装／3033报文构造片段，以及CP3033→20→3049选择；12组CP解码及3组AP报文前缀通过。平台查询、复制、传输、准入和连续执行仍为边界。kind10具有闪烁扫描来源，未证明预拍摄必须经过它；不能把所有供体差异自动列作预拍摄缺口，也不提前以早期快照替换清理后的kind读取。ABI4与生产拍摄逻辑未改。

10月30日对齐范围纠正：旧“文件／最终引用合流”属于我们的验收观察工具，未证明是α1 II原厂功能步骤。它没有调用点不能推出本机缺少原厂释放，也不要求重新接入。实现修改只依据α1 II原厂、C2原厂、当前补丁的调用、参数、顺序、副作用与所有权三方对照；队列、处理、写卡和释放继续复用C2原流程，不为满足观察报告另造完成门禁。

10月30日GitHub QEMU核对：`chocotan/a7c2-qemu`远端main为`840bc146abf3b16019d17d735e3fda380c5f4c16`，已有软件CMOS／光学像素，但仍未报告原厂JPG／MP4。`verify_qemu_upstream.py`记录检出提交和实际host测试；互不重叠批次共77项通过、1项原资产检查跳过。GCC sanitizer构建遇上游JPEG的`-Wclobbered`错误，Clang14保持严格／sanitizer选项通过受影响22项。`audit_precapture_flow.py`对应19个源码／产物阶段；独立符号缺失不代表不可达，当前合并AP源码也没有旧最终引用合流函数的调用。控制F000、文件Finished和像素最终归还分别核实，host通过不等于系统QEMU或实机预拍摄验收。

10月30日菜单来源审计：`audit_native_menu_cache.py` 从ELF重定位解析C2限制描述符和互斥访问器方法，执行原写入、菜单消费者和生产输入片段。185项离线用例通过，未选缓存字节不变。上游互斥规则、容器查找、锁／通知服务及供体规则等价仍未核实。本审计不改相机代码，也不证明花屏已修复；原厂限制与模块就绪状态分别核对，名称数组序号不能当运行时菜单属性ID。

10月29日异步通知接线：MainCap开始／结束现由原冻结队列／invoke交付，在C2原记录状态转换后发送。模式完成流程于清理前快照普通计数通知资格、清理后读取PreCap结束条件，再接回原清理。候选采用回调ABI3、11个既有窗口／280字节。原生命周期、原厂对照及组合成对日志检查通过；首／后续序列接线、AP准入／接收和全部实机预拍摄验收仍未完成。1007是连拍计数元数据，不能当作写卡回执。

10月29日缓存／通知审查：候选补齐由原启用标记控制的缓存ID例外，不改写任一ID；同时修正无关的EndCapture调试等待调用，避免控制器开启误启用等待。候选现为9窗口／242字节。原指令还确认首／后续帧序列选择、PreCap阶段和普通／预拍摄结束决策存在缺失。独立组件通过原代码对照，但辅助输入、特殊等待及回调归属尚未绑定，未加入可加载控制器。不声称实机故障已修好。

10月29日时长对齐替代调试源租约：常规时长与原厂调试覆盖现通过既有异步回调配置C2原队列，关闭及后续重配置均保留F0–F3。版本2控制器前缀在绑定通过后才发布。8窗口／188字节候选通过原厂决策、原回退、忙碌／无操作及成对日志检查。尚未安装；菜单准入、完整拍摄与实机显示恢复仍未验证。

10月29日原厂对齐离线更新：将按generation强启用的帧入口改为参数ID／Frame归属的启用元数据，补齐两处初始化条件，并接回C2原类型函数的profile／debug尾部。原图像引用和最终member delegate继续由原厂处理。6窗口／106字节的类型化转接候选通过原指令组合、生命周期和两个RX地址检查。候选尚未安装，花屏与完整预拍摄仍未解决。

10月29日统一诊断：CP日志独立申请32KiB，保存512条不可覆盖事件及16个Frame身份；通过既有原厂S1注册／回复接口整批回传4KiB，不改固定入口。单个AP模块将原参数／队列、phase5／RAW路径、END、原DropReference和资源回执，与复用的RawInfo／MPR Finished记录到同一文件；CP sender阻塞时AP观察仍可独立落盘。针对性ARM原包装与宿主并发检查通过，完整4KiB原厂回复及CP／AP观察点就绪现已在一台机身默认关闭状态通过，未触发拍摄。诊断容量不等于RAW缓冲数量；花屏及真正预拍摄／保存／最终引用验收仍未解决。

10月29日实机对照：配置租约使原厂队列持续保持时间模式100ms，但半按仍花屏。60条事件全部保留，可见队列数量／状态始终为零。配置冲突已纠正，崩溃未修复。诊断候选读取原参数缓存，并复用phase5描述回调，仅在原函数前记录前两个Frame身份／分类，原调用透传一次，不改像素或图像引用。针对性执行检查通过；传感器预拍摄、保存文件及最终引用仍未验收。

[首页](../../README.zh-CN.md) · [English](../en/development.md)

这一篇是给维护者和 AI 的唯一总览。先读 [AGENTS.md](../../AGENTS.md)：那里是不能违反的规则。本页讲代码怎么组织、怎么协作；细节请直接看本页指向的代码。

10月28日控制候选：帧／引用、取消和仲裁转接已组合为8个CP窗口、共252字节，AP固件与固定模块入口不改。独立目录核心7684字节、控制模块12652字节及异步原厂菜单伴随模块已备为一批默认关闭的运行时加载。α1 II只补缺失的仲裁决策；队列、引用通知、处理和写卡继续复用C2。原厂已有请求的直接通知跳过请求表修改／仲裁，连同第四参数完整保留。针对性原厂指令检查、五项宿主菜单用例、2561回复的宿主合并任务及真实零写入预检通过；两份当前机身备份与精确逆向已备。安装仍需本次具体确认，候选尚未写入。真实预拍摄、SD图像内容、各格式容量及最终像素引用归还尚未验证；结果读取只判定控制闭环。V5半按花屏仍是未解决的历史故障。

10月28日实机修正：独立原厂控制候选虽加载成功，首次半按仍复现类似连拍的闪烁、花屏并崩溃，现已退役，禁止重载。用户取电池重启后取景正常；只读检查发现保存／运行时预拍摄仍开启。断电清除运行模块，持久CP转接仍安装。根因未明，正沿α1 II与C2决策的生产／消费关系核对；离线装载与ABI检查没有验证完整拍摄路径。

10月29日诊断更新：可选CP首批事件及AP同步落盘日志覆盖原厂S1前后、拍摄发送／实际接收、队列样本和控制完成；就绪状态直接写同一文件，省掉额外查询任务。宿主中断调用与ARM原厂访问器检查通过，实机短半按诊断仍待进行。管理器初始化错误已反馈到SDK回执；另用原厂AP setter修正恢复遗漏：备份服务显示关闭时应用getter仍开启。原花屏根因仍未解决。

10月29日诊断修正：首次短半按仍花屏。文件虽跨重启保留，开启前的取消／空仲裁噪声已挤满CP首批事件，关键半按段缺失。现改为接受开启后才记录，合并重复状态并保留实时队列样本；PCLOG002将每次诊断读取的意图与sender返回配对，旧文件缺少逐次返回不能认定调用卡死。实际噪声回放与中断调用检查通过。这些是采集修复，原花屏根因仍未明。

10月29日配置修正候选：实机半按轨迹显示控制仍开启时，C2原厂队列从时间模式100ms变成数量模式0。执行原始指令复现了覆盖：C2重读其现有策略／时长输入，α1 II常规路径使用传入时长。动态控制器现改为在原厂所属任务中租用C2配置输入、调用原厂配置函数，并在关闭时恢复；针对性检查中后续原厂重配仍保持100ms。不刷固件，是否修复花屏仍待实机对照。

## 范围

- 相机：只支持 Sony ILCE-7CM2、固件 2.01。
- 产品：3.0 桌面程序（`desktop.py`），支持 Windows 10／11 x64 和 macOS 14+ Apple Silicon。两个平台共用界面、规划、相机写入和恢复；只有 USB 驱动、提权和存储卷处理因系统而异。
- 旧版命令行工具（`FL23.cmd`、`lut.py`、`recovery.py`、`shutter.py`、`vertical.py`、`a7look_*.py`、`raw_*.py`）保留给高级用户。它们基于备份的流程，与桌面版不需要备份的直接操作相互独立。

## 目录

10月28日更新：单个常驻AP管理器现可加载同步CP任务，任务返回后卸载，仅保留实际AP回调模块。实机核心／Frame合并批次已完成全部上传读回及纯任务卸载；一张普通RAW的AP六键、输出文件和原厂Finished也已匹配。CP最终资源身份／归还仍未解决。下一候选改在原厂phase16的CP→Liro通知处观察，核对原生请求／回复回显字段，并通过管理器共享结果从内存读取AP报告。针对性ARM／宿主检查通过，候选仍待冷启动加载及实机验证。原厂队列、Frame和MBF处理继续作为实际流程，回调代码保留至关机。

当前实机检查点（替代下方旧检查点的现状描述）：单窗口CP入口已安装，独立5468字节RX核心、原厂跨核分发、两次资源free及AP关闭回执已在一台机身通过，用户随后确认普通拍摄／回放正常。`native_passive_capture_binding.c`现独立绑定已安装AP桥与原厂MPR Finished槽；原调用只透传一次，解绑后NODELETE状态仍保留，不发送CP拍摄控制。`build_native_passive_capture.py`核实源调用点／PLT／GOT与符号owner，`verify_passive_capture_binding.py`运行显式宿主AP／MPR模型。实机绑定及一张普通RAW身份／文件／Finished匹配已通过，原回调已恢复，支持4字节RawInfo对齐；`support/passive_receipt.py`区分文件ACK与CP最终引用完成。

预拍摄是 `dev/precapture/` 下的独立研究支线，尚非桌面功能。`native_ap_binding.c` 拥有常驻线程并观察原厂调用；`native_trace.c` 对应 RAW 键、文件回执及 CP serial，只消费已全部确认的记录。`native_pipeline_driver.c` 在启用前发布 STARTING，在 DRAINING 中保留关闭／改设置事件，直到经校验的终结观察到达。V5 CP 镜像由 `build_cp_integration_candidate.py` 构建，须配套使用同次 runtime ELF、inverse 与 manifest。原生启动测试必须检查常驻发布字及混合代码／记录页的特权写权限。`native_bootstrap.c` 提供临时 SDK 构造函数；`joint_program_worker.c` 执行固定双程序事务，不自动逆向。`joint_deployment.py` 协调显式采集／构建／启动绑定／预检／安装／加载／状态命令，导入和构建不打开 USB。安装需要具体写入确认；只读预检及离线测试不能证明真实拍摄成功。当前限制见[更新日志](changelog.md)的未发布部分。

V5预拍摄实机候选已在半按出现花屏／疑似卡死后撤回。程序窗口仍在机身，用户已确认预拍摄OFF及普通拍摄／回放正常；退役包不得重载。新的仲裁、通知与资源预算组件目前只有离线证据。

后续功能共用原厂入口层及明确的模块／资源契约。策略与诊断优先放在AP功能DSO，CP只处理必须在原厂owner任务内执行的操作。`src/camera_runtime/module_layout.py`离线校验显式区域与模块位置，不访问USB、不分配内存：旧区域锁定新模块，未登记空隙不可用，新代码与可变状态／图像缓冲分离。这是布局约束，并非已实现CP分配器或加载器。CP扩展须确认原厂分配／加载机制，或评估明确的启动预留，同时覆盖栈／堆／页表／DMA／缓存及回调寿命；不以缩减旧诊断、挤占其他功能空隙来容纳新功能。

独立的 `native/cp_heap_region` 服务现已封装原厂CP堆，提供对齐、nonce所有权、边界保护、查询和一次释放。`dev/precapture/build_cp_heap_bootstrap.py`构建固定入口，`build_cp_heap_gateway.py`移除已声明的退役拍摄钩子并生成精确的CP逆向。固定入口只承载基础服务，不作为功能载荷区域。`build_native_heap_client.py`构建可卸载SDK入口与独立NODELETE辅助模块，保留其文件描述符；六步整批操作在第二次64KiB数据申请后保持持有。RPC结果不明时保留调用上下文、禁止重发。原厂分配器／映射指令、写入系统调用模型及回执检查均属离线证据；机身实际可分配容量、运行时IPC、客户端寿命与可执行模块加载仍待验证，普通堆数据不可直接当代码执行。

现有一台机身已返回全部六条真实CP回执：空查询、64KiB申请、持有查询、原厂释放、第二次申请、持有查询；第二块数据租约在该次CP开机周期内保持拥有，用户随后确认普通拍摄／回放正常。独立AP关闭回执文件未出现，报告关闭寿命验收仍未通过；不抹去已完成的CP租约证据，也不等于堆内代码加载或预拍摄通过。实际地址与私有boot／所有权回执不写入公开仓库。

`native/cp_heap_registry`为各功能独立申请原厂数据区，提供owner／generation句柄和引用排空；槽存储与数量由调用方拥有，不切分其他功能的租约。`build_cp_runtime_module.py`打包3152字节ARM32模块，无隐式可变状态或动态重定位。原始载荷在两个不同模拟RX页执行，原ELF全部页已解除映射；10项注册表测试在显式合成RAM上执行原厂CP malloc/free。缓存范围与权限转换调查停在真正缓存维护之前；原厂运行时映射的外围锁／调用与跨核心终结契约仍需独立核实，不能拿离线模块执行替代。注册表与代码载荷均未安装到机身。

后续模块入口候选把独立ARM核心上传到原厂堆页，每片写入回执携带实际读回；沿Sony原厂范围API清数据缓存、仅改既有页属性、执行原厂TLB／指令缓存跨核分发，并确认Client域后才发布核心，状态单独存放。生产binding ABI及模型中的四表传播已通过；真实peer分发／缓存一致性和新模块执行仍待本次具体实机测试。`native_module_client.c`合并探测、上传和独立资源生命周期检查，不触发拍摄。

`native/cp_feature_loader`通过既有固定入口提供有序上传／读回、RX发布和常驻feature init／dispatch。每项功能独立申请代码／数据，不以通用卸载跳过回调寿命证明；核心RPC22查询容量，RPC32–36管理功能模块。`cp_s1_passive_feature.c`沿Sony原厂两类注册接口代理／恢复S1处理对象，不改text，仅观察。这个新核心／功能组合目前只有离线验证，等待新boot，与此前已实机执行的核心区分。

| 路径 | 职责 |
| --- | --- |
| `desktop.py` | 入口：界面、`--worker`、`--privileged-worker`（macOS）、`--raw-profile-worker`（Lightroom）、`--offline-self-test` |
| `src/desktopapp/` | 界面（`window.py`、`lookeditor.py`；颜色和状态样式在 `theme.py`）、任务（`jobs.py`）、worker 分发（`worker.py`）、一键安装协调（`allinone.py`）、弹窗文字（`reloadguide.py`、`connectionguide.py`、`lookguide.py`、`completion.py`） |
| `src/desktopapp/actions/` | `catalog.py`：哪些动作会访问相机、哪些需要确认供电。`look_compiler.py`、`sound.py`：离线转换和声音运行时的适配器 |
| `src/desktopapp/platforms/` | 系统相关代码：`usb_drivers.py`（Windows 用 libwdi 装 WinUSB、UAC 提权、卸载）、`windows_pnp.py`、`macos_authorization.py`（终端 + sudo）、`macos_media.py`。`drivers.py`、`macadmin.py` 只是兼容别名 |
| `src/looks/looktool/` | 核心引擎：`direct.py`（不需要备份的事务）、`bundle.py`（组合计划）、`factoryrecover.py`、`compilelook.py`（DCP／CUBE → `.a7look`）、`rawauto.py`／`rawidentity.py`（Lightroom），以及旧版检查点／任务模块 |
| `src/camera_runtime/` | USB 服务会话（`transport.py`）、FL23 规划与资源、macOS 主机辅助（`macos_host.py`）、内置 Sony-PMCA-RE |
| `src/shutter_sound/` | 声音转换／音量、试听、持久安装；`native/` 是 AArch64 相机 worker |
| `src/vertical/` | 竖屏显示 worker 与竖屏资源（**正在重写**） |
| `src/fl23/` | 旧版独立 FL23 安装器；其 `native/` worker 被各引擎复用 |
| `plugins/A7LookAuto.lrplugin/` | Lightroom Classic 自动识别插件 |
| `calibration/` | 编译器使用的 2.01 虚拟响应模型 |
| `dev/desktop/` | 打包（`build.py`、`desktop.spec`、`prepare_assets.py`、`prepare_presets.py`、`profilepack.py`）与桌面测试 |
| `dev/shutter_sound/`、`dev/vertical/`、`dev/usb/` | 测试、模拟器和研究工具 |
| `dev/release/` | v2.x 命令行时代的发布脚本，以及 `check_publication.py` |
| `desktop-assets/`（忽略） | 仅用于发行的输入：默认六款、配对配置库、Windows／macOS 辅助程序 |
| `build/`、`dist/`（忽略） | 缓存、私有证据和构建产物 |

## 一次点击如何变成相机写入

1. **界面**（`window.launch`）：写入类动作先弹出供电和机型确认，请求里带上 `power_confirmed=True`。界面线程从不直接调用相机、驱动或原生 worker。
2. **任务**（`jobs.new_job`）：创建 `<数据目录>/runs/<UTC 时间>-<动作>-<id>/`，写入 `request.private.json`（schema `a7c2-desktop-job/1`）和 `status.private.json`。
3. **Worker**（`desktop.py --worker`）：每个任务一个新子进程。macOS 上的相机动作会先通过每个任务单独生成的终端 sudo 脚本，以 root 重新运行同一个 worker。Worker 写 `worker.log`，状态依次为 `RUNNING`，然后是带 `result` 的 `SUCCEEDED`，或带 `error`、`error_type` 和完整堆栈的 `FAILED`。
4. **分发**（`worker.run`）：把动作交给对应引擎，见下方动作表。
5. **界面收尾**（`window.finished`）：读取状态和 `result.phase`，弹出相应提示：断电重开、资源重开、声音提示或安装完成。

`SUCCEEDED` 只代表 worker 正常返回，下一步要看阶段（phase）：

| 阶段 | 含义 |
| --- | --- |
| `AWAITING_RELOAD`／一键安装的 `WAIT_RELOAD` | 已写入并完整读回，需要用户断电重开 |
| `AWAITING_RESOURCE_RELOAD`／`WAIT_RESOURCE_RELOAD` | 名称已写、程序未写；断电重开后继续 |
| `LOADED`／`COMPLETE` | 新开机后核对通过（`COMPLETE` 另外记录了机主的实机检查） |
| `NEEDS_REVIEW` | 已停止。保留现场，结果不明的写入绝不重放 |

数据目录：Windows 为 `%LOCALAPPDATA%\A7C2Tools`，macOS 为 `~/Library/Application Support/A7C2Tools`，可用 `A7C2_DESKTOP_DATA` 覆盖。界面设置保存在 `desktop.json`。

## 动作表

| 动作 | 引擎 | 说明 |
| --- | --- | --- |
| `setup_all` | `allinone.run` | 一键安装／继续；在同一进程内调用其他动作 |
| `driver_scan`、`usb_prepare`、`driver_install`、`driver_uninstall`、`mac_unmount` | `platforms.usb_drivers` | 只处理 `054C:0E8A`、`054C:0336`；已有 WinUSB／libusbK／libusb0 绑定直接沿用 |
| `connect`、`usb_stability` | `devicesession.Camera`、`usbcheck` | 只读 |
| `direct_factory_reset`（→ `direct_resume_factory`／`direct_verify`） | `looktool.direct` | 内置原厂参考；界面会先识别未完成的事务 |
| `direct_fl23_enable`、`direct_fl23_disable` | `looktool.direct` | |
| `direct_looks_import`（→ `direct_resume_looks`） | `lookbatch` + `looktool.direct`（`install_all`） | `operations`：`slot`、`action=write/restore`、`path`、可选 `name` |
| `vertical_enable`、`vertical_disable` | `looktool.direct`（持久） | 正在重写 |
| `sound_on`、`sound_off` | `looktool.direct`（`sound_enable/disable`） | |
| `sound_import`、`sound_volume` | `actions.sound` → `shutter_sound.sound_cli` | 只在电脑上处理，不连接相机 |
| `sound_audition`、`sound_install`、`sound_verify`、`sound_restore_sound` | `actions.sound` | 相机操作 |
| `compile_look` | `actions.look_compiler` → `looktool.compilelook` | 离线 |
| `plugin_install` | `desktopapp.plugins` | 可选 Lightroom 插件，自带 ExifTool |
| `fl23_*`、`look_*`、`restore*` | 旧版引擎 | 基于备份的旧流程，为兼容历史和命令行保留 |

替换前端时，只需调用 `jobs.new_job(action, arguments)` 和 `jobs.worker_command(...)`，并按上表理解阶段。参数名与 `Window.common()` 和动作表保持一致。

## 核心流程

**直接事务**（`looktool/direct.py` 的 `DirectJob`）：
1. `plan()` 是纯函数：把相机当前字节转换为目标字节和要改的设置，每种模式只改自己声明的区域。`bundle.plan()` 把多个模式（FL23、外观、ST 恢复、声音、竖屏）叠成一个计划。
2. `run_direct()` 的顺序：读取当前状态 → 生成计划 → 保存 `PLANNED` → 原生预检 → 先写名称、再写程序窗口 → 完整读回程序 → 名称资源 → 设置 → WBI → `AWAITING_RELOAD`。每一步都记在 `direct.private.json` 里。
3. 名称写完后，如果只读重新挂载返回 EBUSY，就停在 `AWAITING_RESOURCE_RELOAD`。等核对到新的开机后，再用新事务写程序。
4. `verify_direct()` 用当前字节重新算一遍计划，必须已经无事可做；再核对 RAM 和已保存设置、确认 `boot_id` 已经变化（证明确实冷启动过），并确认已加载的程序与磁盘一致。恢复原厂另外要求 `/usr` 为只读挂载。

**一键安装**（`allinone.py`，状态保存在 `setup.private.json`）：
`READY → DRIVERS → PREPARED → INSTALLING → WAIT_RELOAD →（核对）→ FINALIZING → COMPLETE`，另有 `WAIT_RESOURCE_RELOAD` 分支。
- `FINALIZING` 阶段接入声音、安装插件和 RAW 映射，并核对竖屏的持久化状态。
- 失败后再点继续：写入前就失败的子事务会改用新的 `install-retry-*` 计划；结果不明的则停止，保留现场。

**恢复原厂**：内置参考 `src/looks/assets/factory-regions-2.01.json` 只包含本项目会修改的区域的通用原厂字节，不含完整固件或机身数据。这些区域以外的字节和机身校准都保持不变。中断后从当前字节继续（`factoryrecover.pending`）。

**USB 服务入口**（`camera_runtime/transport.Session`）：
1. 检查普通 USB 的产品字符串。
2. 认证。
3. 等待 `0336` 出现。
4. 再次认证。
5. 用属性 `00e70003`（十六进制文本序列号摘要）绑定机身。

如果 `0336` 始终没出现、相机回到了 `0E8A`，会冷却 30 秒后重试，最多 3 次。认证没到达 `0336` 时，之后不会再向相机发送任何命令。

**声音**（`src/shutter_sound/`）：`media.py`／`native_codec.py` 在电脑上转换音频；`sound_cli.py` 同时驱动桌面版和 `shutter.py` 的流程；`candidate.py`／`boot_sound.py`／`files_worker.py` 构建固定的原生修改。试听和确认记录是可选的，不影响保存。

**外观转换**：`compilelook.py` 解析 DCP 的 LookTable／色调曲线，或 ST／sRGB 的 CUBE，再用 `calibration/a7c2-2.01.virtual.npz` 拟合成机内色表，不需要 Lightroom。支持哪些输入见 [LUT 格式](lut-formats.md)。

## 构建与测试

使用原生 64 位 Python 3.11：

```text
python -m pip install --no-build-isolation -r desktop-requirements.txt pyinstaller==6.16.0 pytest==8.3.5
python -m pytest dev/desktop dev/shutter_sound/tests dev/vertical -q
python desktop.py
```

根目录的 `conftest.py` 在所有测试中禁止枚举实体 USB。其他测试：`python -m unittest discover -s src/looks/tests`，以及 `src/fl23/tests`、`src/camera_runtime/tests`、`dev/usb/tests`。私有样本（`A7C2_RESEARCH_FIXTURES`）是可选的，没有时相关测试会跳过。

**打包：**
1. 准备被 Git 忽略的发行资源：`python dev/desktop/prepare_assets.py`。用 `--preset-archive <zip>` 从导出的资源包或 Windows 安装包中导入默认六款和配对库；用 `--export-presets <zip>` 导出资源包。
2. 构建：`python dev/desktop/build.py`。

产物：
- **Windows**：`dist/A7C2Tools-Windows-x64.zip`，包含 `A7C2Tools.exe`、`_internal/`、`Profiles/`（配对库）、两份 README 和 `LICENSE`。
- **macOS（仅 Apple Silicon）**：`dist/A7C2Tools-macOS-arm64.dmg`，配对库在 APP 内部（`desktop-assets/profile-library-v1`）。
- `profilepack.py` 要求富士 11 组、理光彩色 4 组配对全部齐全，否则拒绝打包。黑白配对只有满足独立误差标准（MAE ≤3/255、P95 ≤12/255）才能加入。

CI：`.github/workflows/desktop-preview.yml` 在原生 Windows 和 `macos-15` runner 上构建并上传产物，不发布 Release。修改 `dev/desktop/native-build-request.json` 会触发 Apple Silicon 构建。ARM64 上 Keystone／Unicorn 从源码编译（需要 Xcode 命令行工具和 CMake 3.31.6）；Zig 版本为 0.13.0。

安装包没有 Developer ID 签名。离线测试、打包自检和字节读回都不能证明相机能安全启动，也不能证明颜色或声音正确。实机验收单独记录在[更新日志](changelog.md)中。

## 文档规则

文档保持精简：

| 文件 | 读者 |
| --- | --- |
| `README.md`／`README.zh-CN.md` | 用户：下载、操作指南、常见问题 |
| `docs/*/lut-formats.md` | 用户：支持的 LUT／DCP 输入 |
| `docs/*/changelog.md` | 所有人：版本历史和测试记录 |
| `docs/*/notices.md` | 所有人：来源与许可 |
| `docs/*/development.md` | 维护者和 AI：本页 |
| `AGENTS.md` | AI：不能违反的规则 |

每篇英文文档在同一路径下都有对应的简体中文版，两者保持同步。不要再新增按功能拆分的说明或研究笔记：直接读代码，把决策记在更新日志或提交说明里。历史文档保留在 git 历史中。
