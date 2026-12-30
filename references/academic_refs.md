# NIDS 论文：学术/技术类参考文献核验与条目草稿

**核验日期：** 2026-12-27（Asia/Shanghai）  
**对应计划：** `安全通论_NIDS实验计划_定稿v2.md` 第 12 节  
**范围：** 学术论文、研究报告与官方技术文档；不含中国法律政策（由另一文件处理）。  
**结论：** 主编号 [1]–[18] 全部核验通过，**0 条“待核”**。其中学术论文/报告 12 条、官方技术文档 6 条（MITRE ATT&CK 3 条、Nmap 1 条、LinuxServer 1 条、Docker 1 条）。另附 3 篇已核验的备选补充论文，**不编号，不计入 18 条**。

> 使用提醒：以下编号按“第1章→第8章”的建议首次引用顺序排列，与计划第 12 节的原序号不同，对照见第二节。若正文在第1章就展开 FGSM/PGD，或第2章先讲端口扫描再讲 DoS，应按实际首次出现位置重排编号。

---

## 一、核验依据与总体结论

- **核对内容：** 作者、题名、会议/期刊、年份、卷、期、页码/文章号、DOI/URL、访问日期。
- **核验依据：** Crossref REST API（12 个 DOI 的元数据）、DOI Handle API（全部 DOI 可解析）、OpenAlex（交叉核对卷期、页码和摘要）、DataCite（arXiv DOI）、NIST CSRC 页面、arXiv API、ICLR 2015 页面与论文 PDF、SciTePress 论文 PDF、WTMC 2021 页面、MITRE ATT&CK 在线条目、Nmap 官方手册子页、LinuxServer 与 Docker 官方文档。
- **结论：** 未发现作者、题名、年份、卷期、页码的实质性错误；发现若干**缺项**（页码、DOI、期号、会议全称）和**版本年份需二选一**的问题，见下表。

### 1.1 与计划第 12 节对照：需补/需改的细节

| 计划位置 | 计划原文要点 | 核验结论 | 建议处理 |
|---|---|---|---|
| [1] NIST | 作者、题名、2007 年正确 | 正确；NIST CSRC 载明 2007 年 2 月发布 | 可补 DOI；**不要**写成 Rev.1（2012 年 Rev.1 仅为草案，从未成为正式版） |
| [2] Sommer & Paxson | 未列页码 | 页码为 305–316 | 补页码 |
| [3] Buczak & Guven | 2016, 18(2):1153-1176 | 正确 | 2015-10-26 为在线首发，按卷期年 2016 著录 |
| [5] Sharafaldin et al. | “ICISSP. 2018:108-116” | 年份、页码、DOI 正确 | 会议全称补为第 4 届 ICISSP；出版者 SciTePress |
| [6] Engelen et al. | “WTMC/SPW 2021” | 正确；正式论文集为 2021 IEEE SPW | 保持；可注明 WTMC 2021 |
| [7] Liu et al. | 未列 DOI | DOI 为 10.1109/CNS56114.2022.9947235 | 补 DOI |
| [11] Breiman | “45:5-32” | 卷页正确，但缺期号 | 补期号：45(1):5-32 |
| [12] Chen & Guestrin | “Proceedings of the 22nd ACM SIGKDD” | 页码、DOI 正确 | 补全会议全称 |
| [9][10] arXiv 两条 | “2014/2015”“2017/2018” | 分别是“预印本首发年/会议正式发表年” | 最终条目**二选一**；本稿按 arXiv 2014、2017 著录，并在备注给 ICLR 2015/2018 |
| [17] LinuxServer | “默认容器 SSH 端口为 2222” | 官方示例和参数表使用 2222:2222（ssh port） | 建议改述为“官方示例/参数表使用 2222 端口”（文档未逐字写“默认”） |
| [16]–[18] 技术文档 | 只给 URL | 均可用；均为动态页面 | 采用访问日期 2026-12-27；MITRE 另记技术条目版本/修改日期 |

**未发现**计划把主要作者姓名、论文题名、期刊名、年份、卷期或页码写错。计划中未给出的 DOI、页码、期号属于“缺项”，不是错误。

---

## 二、编号与首次引用位置总览

| 新编号 | 计划§12原号 | 文献（简） | 建议首次引用 | 主要支撑 |
|---|---|---|---|---|
| [1] | 1 | Scarfone & Mell，NIST SP 800-94（2007） | 第1章「研究内容」；第2章「NIDS/IPS 基础」 | IDS/IPS 定义、检测方法、误报/漏报 |
| [2] | 2 | Sommer & Paxson（2010） | 第1章「研究现状」；第5、6章局限 | ML-NIDS 部署落差、评估陷阱 |
| [3] | 3 | Buczak & Guven（2016） | 第1章「研究现状」；第4章「模型选型」 | ML/DM-NIDS 方法综述 |
| [4] | 4 | Ring et al.（2019） | 第1章；第3章「数据集选择」 | NIDS 数据集评估维度 |
| [5] | 8 | Vitorino et al.（2023） | 第1章「研究空白」；第6章 | 现实对抗 NIDS 攻击/防御 SoK |
| [6] | 15 | MITRE ATT&CK T1498 | 第2章「DoS/DDoS」 | 网络 DoS、可用性影响 |
| [7] | 13 | MITRE ATT&CK T1046 | 第2章「端口扫描」；第6章 6.3 | 网络服务发现、窗口内顺序探测 |
| [8] | 14 | MITRE ATT&CK T1110 | 第2章「暴力破解」 | 凭据暴力尝试 |
| [9] | 5 | Sharafaldin et al.（2018） | 第3章「CICIDS2017」 | 数据集生成、80 特征、按日攻击分布 |
| [10] | 6 | Engelen et al.（2021） | 第3章「数据质量」 | >20% 轨迹重建/重标 |
| [11] | 7 | Liu et al.（2022） | 第3章「改进版数据来源」 | 错误普遍性；CNS 2022 改进版 |
| [12] | 11 | Breiman（2001） | 第4章「Random Forest」 | RF、OOB、变量重要性 |
| [13] | 12 | Chen & Guestrin（2016） | 第4章「XGBoost」 | 可扩展树提升 |
| [14] | 9 | Goodfellow et al.（2014） | 第6章「对抗样本/FGSM」 | 线性假设、FGSM、迁移 |
| [15] | 10 | Madry et al.（2017） | 第6章「PGD/对抗训练」 | 鲁棒优化、PGD、对抗训练 |
| [16] | 16 | Nmap Project | 第7章 ELab | Nmap 与扫描选项 |
| [17] | 17 | LinuxServer.io | 第7章 ELab | OpenSSH 容器配置 |
| [18] | 18 | Docker Inc. | 第7章 ELab | Compose internal 网络隔离 |

---

## 三、参考文献表草稿（GB/T 7714—2015 风格，顺序编码制）

```text
[1] SCARFONE K, MELL P. Guide to Intrusion Detection and Prevention Systems (IDPS): NIST Special Publication 800-94[R/OL]. Gaithersburg, MD: National Institute of Standards and Technology, 2007[2026-12-27]. https://doi.org/10.6028/NIST.SP.800-94.

[2] SOMMER R, PAXSON V. Outside the Closed World: On Using Machine Learning for Network Intrusion Detection[C]//2010 IEEE Symposium on Security and Privacy. Piscataway, NJ: IEEE, 2010: 305-316. DOI: 10.1109/SP.2010.25.

[3] BUCZAK A L, GUVEN E. A Survey of Data Mining and Machine Learning Methods for Cyber Security Intrusion Detection[J]. IEEE Communications Surveys & Tutorials, 2016, 18(2): 1153-1176. DOI: 10.1109/COMST.2015.2494502.

[4] RING M, WUNDERLICH S, SCHEURING D, et al. A Survey of Network-Based Intrusion Detection Data Sets[J]. Computers & Security, 2019, 86: 147-167. DOI: 10.1016/j.cose.2019.06.005.

[5] VITORINO J, PRAÇA I, MAIA E. SoK: Realistic Adversarial Attacks and Defenses for Intelligent Network Intrusion Detection[J]. Computers & Security, 2023, 134: 103433. DOI: 10.1016/j.cose.2023.103433.

[6] MITRE ATT&CK. Network Denial of Service: Technique T1498[EB/OL]. (2025-10-24)[2026-12-27]. https://attack.mitre.org/techniques/T1498/.

[7] MITRE ATT&CK. Network Service Discovery: Technique T1046[EB/OL]. (2026-11-03)[2026-12-27]. https://attack.mitre.org/techniques/T1046/.

[8] MITRE ATT&CK. Brute Force: Technique T1110[EB/OL]. (2026-11-03)[2026-12-27]. https://attack.mitre.org/techniques/T1110/.

[9] SHARAFALDIN I, HABIBI LASHKARI A, GHORBANI A A. Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization[C]//Proceedings of the 4th International Conference on Information Systems Security and Privacy (ICISSP 2018). Setúbal: SciTePress, 2018: 108-116. DOI: 10.5220/0006639801080116.

[10] ENGELEN G, RIMMER V, JOOSEN W. Troubleshooting an Intrusion Detection Dataset: The CICIDS2017 Case Study[C]//2021 IEEE Security and Privacy Workshops (SPW). Piscataway, NJ: IEEE, 2021: 7-12. DOI: 10.1109/SPW53761.2021.00009.

[11] LIU L, ENGELEN G, LYNAR T, et al. Error Prevalence in NIDS Datasets: A Case Study on CIC-IDS-2017 and CSE-CIC-IDS-2018[C]//2022 IEEE Conference on Communications and Network Security (CNS). Piscataway, NJ: IEEE, 2022: 254-262. DOI: 10.1109/CNS56114.2022.9947235.

[12] BREIMAN L. Random Forests[J]. Machine Learning, 2001, 45(1): 5-32. DOI: 10.1023/A:1010933404324.

[13] CHEN T, GUESTRIN C. XGBoost: A Scalable Tree Boosting System[C]//Proceedings of the 22nd ACM SIGKDD International Conference on Knowledge Discovery and Data Mining. New York, NY: ACM, 2016: 785-794. DOI: 10.1145/2939672.2939785.

[14] GOODFELLOW I J, SHLENS J, SZEGEDY C. Explaining and Harnessing Adversarial Examples[EB/OL]. arXiv:1412.6572, 2014[2026-12-27]. https://arxiv.org/abs/1412.6572. DOI: 10.48550/arXiv.1412.6572.

[15] MADRY A, MAKELOV A, SCHMIDT L, et al. Towards Deep Learning Models Resistant to Adversarial Attacks[EB/OL]. arXiv:1706.06083, 2017[2026-12-27]. https://arxiv.org/abs/1706.06083. DOI: 10.48550/arXiv.1706.06083.

[16] NMAP PROJECT. Nmap Reference Guide[EB/OL]. [2026-12-27]. https://nmap.org/book/man.html.

[17] LINUXSERVER.IO. OpenSSH Server[EB/OL]. [2026-12-27]. https://docs.linuxserver.io/images/docker-openssh-server/.

[18] DOCKER INC. Networking in Compose[EB/OL]. [2026-12-27]. https://docs.docker.com/compose/how-tos/networking/.

```

**著录说明：**

- [14][15] 若学校要求按会议论文著录，可改为 ICLR 2015、ICLR 2018（见对应条目备注）；若按 arXiv 预印本著录，则年份分别是 2014、2017，不要在一条中写“2014/2015”或“2017/2018”。
- 会议论文的出版地/出版者是按常见写法补全的：IEEE→Piscataway, NJ，ACM→New York, NY，SciTePress→Setúbal。若学院模板省略出版地/出版者，可删去。
- 期刊文章用 [J]，会议论文用 [C]，报告用 [R/OL]，在线资源用 [EB/OL]；如学校模板另有规定（如 [J/OL]），以模板为准。

---

## 四、逐条核验、建议引证位置与支撑事实

### [1] Scarfone & Mell（2007）— NIST SP 800-94

- **建议引用位置：** 第1章「研究内容」界定 NIDS 的监测/告警定位；第2章「NIDS/IPS 基础」区分 IDS 与 IPS，介绍检测方法与误报/漏报；第4章「评价指标」解释 FP/FN。
- **可支撑的具体事实：**
  - NIST SP 800-94 定义：IDS 是自动化入侵检测过程的软件；IPS 在具备 IDS 全部能力之外，还可尝试阻止可能的事件。
  - 常用检测方法包括特征检测（signature-based）、异常检测（anomaly-based）和状态协议分析（stateful protocol analysis）。
  - 误报（false positive）是良性活动被误判为恶意，漏报（false negative）是未能识别恶意活动；两者不可能完全消除，降低一类常会提高另一类。
  - 原文强调 IDPS 无法提供完全准确的检测。
- **核验链接：** NIST CSRC <https://csrc.nist.gov/pubs/sp/800/94/final>；DOI <https://doi.org/10.6028/NIST.SP.800-94>；Crossref <https://api.crossref.org/works/10.6028/NIST.SP.800-94>。
- **备注：** 2007 年 2 月发布；计划正确。CSRC 页面注明 2012 年 SP 800-94 Rev.1 为公开征求意见草案、从未成为正式出版，故引用 2007 年正式版，不写“Rev.1”。

### [2] Sommer & Paxson（2010）— Outside the Closed World

- **建议引用位置：** 第1章「研究现状」说明 ML-NIDS 的研究—部署落差；第5章「数据偏差/误差分析」的局限讨论；第6章「评估边界」说明基准内性能不等于真实环境有效；第8章展望可回引。
- **可支撑的具体事实：**
  - 论文指出：尽管有大量学术研究，机器学习在真实运行的网络入侵检测中仍然少见，学术研究与实际部署之间存在明显落差。
  - 论文论证网络入侵检测任务与常见机器学习应用存在本质差异，并归纳其特有挑战；常被概括为基数谬误（base rate fallacy）、语义鸿沟（semantic gap）与封闭世界假设（closed-world assumption）。
  - 论文给出加强未来异常检测研究的若干准则。
- **核验链接：** DOI <https://doi.org/10.1109/SP.2010.25>；Crossref <https://api.crossref.org/works/10.1109/SP.2010.25>；OpenAlex 摘要 <https://api.openalex.org/works/doi:10.1109/SP.2010.25>。
- **备注：** 计划信息正确，仅缺页码（305–316）。会议为 2010 IEEE Symposium on Security and Privacy（IEEE S&P）。

### [3] Buczak & Guven（2016）— ML/DM for Cyber Security Intrusion Detection

- **建议引用位置：** 第1章「AI-NIDS 研究现状」；第4章「模型选型」的综述背景；第4章训练/评估时可回引“数据质量与算法复杂度挑战”。
- **可支撑的具体事实：**
  - 该文是对网络入侵检测中机器学习（ML）与数据挖掘（DM）方法的聚焦文献综述，包含各方法的简短教程。
  - 综述涵盖常用网络安全数据集、算法复杂度、将 ML/DM 用于网络安全的挑战，并给出方法选用建议。
- **核验链接：** DOI <https://doi.org/10.1109/COMST.2015.2494502>；Crossref <https://api.crossref.org/works/10.1109/COMST.2015.2494502>；OpenAlex 摘要 <https://api.openalex.org/works/doi:10.1109/COMST.2015.2494502>。
- **备注：** 正式卷期 2016, 18(2): 1153–1176；在线首发 2015-10-26（OpenAlex 的 publication_year 因此显示 2015，但卷期年为 2016）。计划按 2016 著录正确。

### [4] Ring et al.（2019）— A Survey of Network-Based Intrusion Detection Data Sets

- **建议引用位置：** 第1章「研究现状」；第3章「数据集选择/评估维度」；第5章「数据偏差讨论」。
- **可支撑的具体事实：**
  - 标注数据是训练和评估基于异常的 NIDS 的前提；该文对基于网络的 NIDS 数据集做了聚焦综述，并区分 packet-based 与 flow-based 网络数据。
  - 论文从数据量、采集环境等多维属性评估数据集对特定评估场景的适用性，讨论各数据集的特殊性。
  - 论文最后给出数据集使用与创建的建议。
- **核验链接：** DOI <https://doi.org/10.1016/j.cose.2019.06.005>；Crossref <https://api.crossref.org/works/10.1016/j.cose.2019.06.005>；开放预印本 <https://arxiv.org/abs/1903.02460>。
- **备注：** 正式版 2019, 86: 147–167；预印本 arXiv:1903.02460v2（2019-07-06）可用于核对内容。计划信息正确。

### [5] Vitorino et al.（2023）— SoK: Realistic Adversarial Attacks and Defenses for Intelligent NID

- **建议引用位置：** 第1章「研究空白」指出 NIDS 对抗研究需要现实约束；第6章「威胁模型/特征约束」说明多数攻击面向图像等领域设计、未必满足网络协议约束；第6章「局限」说明未验证可实现性时不能称真实攻击。
- **可支撑的具体事实：**
  - 该 SoK 系统整理面向网络入侵检测的对抗攻击与防御；指出大量既有攻击并非针对通信网络与协议约束设计，可能产生不现实的 NIDS 对抗样本。
  - 论文定义“现实”对抗样本所需的基本属性，并给出面向真实网络实验的研究准则，同时列出开放挑战。
- **核验链接：** DOI <https://doi.org/10.1016/j.cose.2023.103433>；Crossref <https://api.crossref.org/works/10.1016/j.cose.2023.103433>；OpenAlex 摘要 <https://api.openalex.org/works/doi:10.1016/j.cose.2023.103433>。
- **备注：** 卷 134，文章号 103433；2023-08-18 在线发表，2023 年 11 月卷期。计划信息正确。

### [6] MITRE ATT&CK T1498 — Network Denial of Service

- **建议引用位置：** 第2章「DoS/DDoS 概念与可用性目标」；第1章 1.1 表；第7章说明不在本地执行 DoS/DDoS 的安全边界。
- **可支撑的具体事实：**
  - T1498 描述：对手可实施 Network Denial of Service 攻击，以降低或阻断目标资源对用户的可用性；可通过耗尽网络带宽等方式实施，目标包括网站、邮件、DNS、Web 应用等。
  - 攻击可由单一系统或多个分布的系统发出（后者即 DDoS）；常涉及 IP 地址伪造、僵尸网络。
  - 页面标注 Tactic 为 **Impact**，Impact Type 为 **Availability**；子技术为 T1498.001 Direct Network Flood 与 T1498.002 Reflection Amplification。
- **核验链接：** <https://attack.mitre.org/techniques/T1498/>。
- **备注：** 动态页面；核验时 Enterprise ATT&CK v20.2、技术条目版本 1.2、Last Modified 2025-10-24。无固定出版年，按访问日期著录。

### [7] MITRE ATT&CK T1046 — Network Service Discovery

- **建议引用位置：** 第2章「端口扫描/网络服务发现」；第1章 1.1 表；第6章 6.3 窗口级 PortScan 补充分析；第7章 ELab 扫描案例。
- **可支撑的具体事实：**
  - T1046 描述：对手试图获取远程主机和本地网络基础设施设备上运行的服务清单；常见方法包括端口扫描、漏洞扫描和/或字典扫描。
  - 页面标注 Tactic 为 **Discovery**，无子技术；即端口/服务发现属于侦察阶段，不等同于已经成功入侵。
  - 页面给出的检测策略 DET0376 强调在时间窗口内关联进程创建、socket 连接和“sequential destination IP probing”（AN1057），并提到可用 auditd、netflow/pcap 等遥测发现扫描工具/脚本行为（AN1058）。这可作为 6.3 窗口级分析的动机之一（注意该检测策略是主机/网络遥测视角）。
- **核验链接：** <https://attack.mitre.org/techniques/T1046/>。
- **备注：** 动态页面；核验时技术条目版本 3.2、Last Modified 2026-11-03。无固定出版年，按访问日期著录。

### [8] MITRE ATT&CK T1110 — Brute Force

- **建议引用位置：** 第2章「暴力破解」；第1章 1.1 表；第7章 ELab 的 SSH 口令尝试演示。
- **可支撑的具体事实：**
  - T1110 描述：当密码未知，或已获得密码哈希时，对手可通过重复/迭代的机制系统性地猜测口令，以获取账户访问权；可针对会校验凭据的服务在线实施，也可离线针对哈希实施。
  - 页面标注 Tactic 为 **Credential Access**；子技术包括 T1110.001 Password Guessing、T1110.002 Password Cracking、T1110.003 Password Spraying、T1110.004 Credential Stuffing。本文 FTP/SSH-Patator 属于在线服务口令猜测的语境（对应 T1110.001）。
- **核验链接：** <https://attack.mitre.org/techniques/T1110/>。
- **备注：** 动态页面；核验时技术条目版本 2.8、Last Modified 2026-11-03。无固定出版年，按访问日期著录。注意 T1110 同时覆盖在线猜测与离线破解，不能把“暴力破解”窄化为只针对 SSH。

### [9] Sharafaldin, Habibi Lashkari & Ghorbani（2018）— CICIDS2017 原始论文

- **建议引用位置：** 第3章「CICIDS2017 数据来源与采集设计」；第3章 3.3「时间切分限制」；第2章「典型攻击类型」；第4章基线背景。
- **可支撑的具体事实：**
  - 论文在综述 1998 年以来 11 个可用数据集后，构建了包含良性流量与 7 类常见攻击网络流的标注数据集 CICIDS2017。
  - 采集期为 2017-07-03 09:00 至 2017-07-07 17:00，连续 5 天；周一只含良性流量，攻击安排在周二至周五。
  - 按原论文表 2：周二为 Brute Force（FTP/SSH），周三为 DoS/Heartbleed，周四为 Web Attack/Infiltration，周五为 DDoS/Botnet/PortScan。
  - 论文使用 CICFlowMeter 从 PCAP 提取 80 个流特征，并评估 7 种常见机器学习算法。
  - 因此计划 §3.3 的“采集日期与攻击类别分布相关，不能简单按日切分五分类训练/测试”有原文依据：周一只有良性流量，若周一训练、周五测试会缺失多种攻击类。
- **核验链接：** DOI <https://doi.org/10.5220/0006639801080116>；Crossref <https://api.crossref.org/works/10.5220/0006639801080116>；SciTePress 论文 PDF <https://www.scitepress.org/Papers/2018/66398/66398.pdf>。
- **备注：** 会议为第 4 届 ICISSP（2018），pp. 108–116，出版者 SciTePress。计划信息正确。此处是原始 CICIDS2017 论文；本文主实验采用 CNS 2022 改进版（见 [11]），原始版本的样本数不能当作改进版统计。

### [10] Engelen, Rimmer & Joosen（2021）— Troubleshooting an Intrusion Detection Dataset

- **建议引用位置：** 第3章「数据质量/为何采用修正数据」；第5章「标签噪声与评估偏差」；第3章 E0 数据审计的设计依据。
- **可支撑的具体事实：**
  - 论文重新审视 CICIDS2017 的数据采集流水线，发现流量生成、流构建、特征提取和标注中的一系列问题，认为这些问题严重影响数据集的正确性、有效性与可用性。
  - 作者以改进的数据处理方式修正了大部分问题；摘要写明**超过 20% 的原始流量轨迹被重建或重新标注**，最终数据集上的 ML 基准结果显著改善。
  - 该文说明数据采集/标注问题会对模型评估产生巨大影响。
- **核验链接：** DOI <https://doi.org/10.1109/SPW53761.2021.00009>；Crossref <https://api.crossref.org/works/10.1109/SPW53761.2021.00009>；WTMC 2021 配套页面 <https://intrusion-detection.distrinet-research.be/WTMC2021/>。
- **备注：** WTMC 2021 论文，收录于 2021 IEEE Security and Privacy Workshops (SPW)，pp. 7–12。计划“WTMC/SPW 2021”正确。

### [11] Liu et al.（2022）— Error Prevalence in NIDS Datasets

- **建议引用位置：** 第3章 3.1「改进版 CIC-IDS-2017（CNS 2022）的来源与采用理由」；第5章 5.4「数据错误对基准结果的影响」；第3章关于标签审计/Attempted 处理的背景（具体标签规则以 CNS 2022 官方说明为准）。
- **可支撑的具体事实：**
  - 论文对 CIC-IDS-2017 与 CSE-CIC-IDS-2018 做批判性复核，报告了贯穿数据集创建生命周期的许多此前未记录的错误，包括攻击编排、特征生成、文档和标注。
  - 这些错误会动摇依赖该基准的众多研究结论；作者用实验展示其影响，并发布重新构建、标签逻辑经逆向、修正并公开的数据集。
  - 作者建议公开数据集标注逻辑以保证透明度。
- **核验链接：** DOI <https://doi.org/10.1109/CNS56114.2022.9947235>；Crossref <https://api.crossref.org/works/10.1109/CNS56114.2022.9947235>；CNS 2022 改进版说明 <https://intrusion-detection.distrinet-research.be/CNS2022/CICIDS2017.html>；代码仓库 <https://github.com/GintsEngelen/CNS2022_Code>。
- **备注：** 2022 IEEE CNS，pp. 254–262。计划未给 DOI，已补。CNS 2022 改进版页面和 GitHub 是数据源/代码，不是论文，不计入 18 条主编号；如正文需单独著录数据源，可另加 [EB/OL] 或脚注。

### [12] Breiman（2001）— Random Forests

- **建议引用位置：** 第4章 4.1「Random Forest 基线」；第5章 5.1「特征重要性」的 OOB 变量重要性思想来源。
- **可支撑的具体事实：**
  - 随机森林是一组树预测器的组合，每棵树依赖独立同分布抽取的随机向量；随着树数量增加，泛化误差几乎必然收敛到某一极限，且取决于单棵树的强度与树间相关性。
  - 论文讨论 out-of-bag（OOB）估计与变量重要性度量；OOB 变量重要性可理解为置换某变量后 OOB 误分类的增加。
- **核验链接：** DOI <https://doi.org/10.1023/A:1010933404324>；Crossref <https://api.crossref.org/works/10.1023/A:1010933404324>；Springer <https://link.springer.com/article/10.1023/A:1010933404324>。
- **备注：** Machine Learning, 2001, 45(1): 5–32；计划写“45:5-32”缺期号，建议补为 45(1)。正文若采用 scikit-learn 等库的 permutation importance，应与 Breiman 的 OOB 定义区分并写明实现。

### [13] Chen & Guestrin（2016）— XGBoost

- **建议引用位置：** 第4章「XGBoost 强基线」；第4章计算效率/可扩展性说明。
- **可支撑的具体事实：**
  - XGBoost 是可扩展的端到端树提升（tree boosting）系统。
  - 论文提出稀疏感知算法与加权分位数草图（weighted quantile sketch）用于近似树学习，并讨论缓存访问、数据压缩与分片的系统优化，使系统可扩展到数十亿样本。
- **核验链接：** DOI <https://doi.org/10.1145/2939672.2939785>；Crossref <https://api.crossref.org/works/10.1145/2939672.2939785>；ACM <https://dl.acm.org/doi/10.1145/2939672.2939785>。
- **备注：** KDD 2016，pp. 785–794；会议全称为 Proceedings of the 22nd ACM SIGKDD International Conference on Knowledge Discovery and Data Mining。Crossref 将题名存为“XGBoost”+副题“A Scalable Tree Boosting System”，完整题名正确；计划 DOI 正确。

### [14] Goodfellow, Shlens & Szegedy（2014）— Explaining and Harnessing Adversarial Examples

- **建议引用位置：** 第6章「对抗样本定义/威胁模型背景」；第6章 6.4「FGSM 与线性假设」作为 E3 的背景/简化对照；第6章「迁移性观察」；第6章 6.5「对抗训练的背景」。
- **可支撑的具体事实：**
  - 对抗样本是对样本施加小而刻意的最坏扰动后得到的输入，可使模型以高置信度输出错误结果。
  - 论文论证神经网络对对抗扰动脆弱的主要原因是其**线性**本质，并据此提出快速梯度符号法（FGSM）。
  - 对抗样本可跨不同架构和训练集迁移；用对抗样本做对抗训练可降低 MNIST 上 maxout 网络的测试误差。
- **核验链接：** arXiv <https://arxiv.org/abs/1412.6572>；DOI <https://doi.org/10.48550/arXiv.1412.6572>；DataCite <https://api.datacite.org/dois/10.48550/arXiv.1412.6572>；arXiv API <https://export.arxiv.org/api/query?id_list=1412.6572>。
- **备注：** 预印本首发 2014-12-20，v3 更新 2015-03-20；正式发表于 ICLR 2015。计划写“2014/2015”不是单一著录年；本稿按 arXiv 2014 著录并给出 DOI。若按会议著录，应统一改为 2015 及 ICLR 2015 会议信息。原文实验以图像分类为主，不能直接外推为网络攻击；用于 NIDS 时需结合 [5] 的网络约束讨论。

### [15] Madry et al.（2017）— Towards Deep Learning Models Resistant to Adversarial Attacks

- **建议引用位置：** 第6章 6.2/6.4「威胁模型与 targeted PGD」；第6章 6.5「对抗训练：min–max 鲁棒优化」；第6章评估「干净性能—鲁棒性权衡」；第8章展望。
- **可支撑的具体事实：**
  - 论文从鲁棒优化视角研究神经网络对抗鲁棒性，将问题表述为 min–max 形式，并给出训练与攻击方法。
  - 论文使用投影梯度下降（PGD）作为内层强攻击，提出对抗训练，并讨论“对一阶对手的安全性”这一保证。
  - 论文报告可训练出对多种对抗攻击显著更鲁棒的网络，并公开代码与模型。
- **核验链接：** arXiv <https://arxiv.org/abs/1706.06083>；DOI <https://doi.org/10.48550/arXiv.1706.06083>；DataCite <https://api.datacite.org/dois/10.48550/arXiv.1706.06083>；arXiv API <https://export.arxiv.org/api/query?id_list=1706.06083>。
- **备注：** 预印本首发 2017-06-19，v4 更新 2019-09-04；arXiv 注明 ICLR 2018。计划写“2017/2018”需二选一；本稿按 arXiv 2017 著录。原文实验为 MNIST/CIFAR-10 等图像任务；将其用于 NIDS 是方法借鉴，不构成 NIDS 鲁棒性证据。

### [16] Nmap Project — Nmap Reference Guide

- **建议引用位置：** 第7章 ELab 的 `nmap` 命令与选项说明；第2章端口扫描工具背景。
- **可支撑的具体事实：**
  - Nmap 是开源网络探索与安全审计工具；端口状态包括 open、filtered、closed、unfiltered。
  - 官方手册定义：`-sT`（TCP connect scan）、`-Pn`（跳过主机发现）、`-n`（不做 DNS 解析）、`-p`（指定端口/端口范围）、`--max-retries`（限制端口扫描重传次数）、`--host-timeout`（单主机超时）。计划中的扫描命令各选项均可在手册中找到依据。
- **核验链接：** 手册主入口 <https://nmap.org/book/man.html>；`-sT` <https://nmap.org/book/man-port-scanning-techniques.html>；`--max-retries`/`--host-timeout` <https://nmap.org/book/man-performance.html>；`-Pn` <https://nmap.org/book/man-host-discovery.html>；`-p` <https://nmap.org/book/man-port-specification.html>；`-n` 见 <https://nmap.org/book/man-briefoptions.html>。
- **备注：** 在线手册为《Nmap Network Scanning》第 15 章；页面未署个人作者、未标发布日期，并自述描述“最新版本”的 Nmap，因此以机构作者“Nmap Project”和访问日期 2026-12-27 著录。计划只给主 URL 可保持；逐项核对选项时可用上述子页。

### [17] LinuxServer.io — OpenSSH Server 文档

- **建议引用位置：** 第7章 ELab 的 victim SSH 服务配置与一次性账号设置；第7章“不公网暴露”的边界说明。
- **可支撑的具体事实：**
  - 官方文档支持通过 `PASSWORD_ACCESS` 与 `USER_PASSWORD`（或 `USER_PASSWORD_FILE`）启用密码认证，`USER_NAME` 设置用户名；官方参数表与示例使用 `2222:2222` 作为 SSH 端口。
  - `SUDO_ACCESS=true` 会允许免密 sudo；实验应保持关闭（示例为 `SUDO_ACCESS=false`）。
  - 官方文档明确表示不鼓励在面向公网的 SSH 端点上使用密码认证——这支持本文仅在隔离容器网络内使用一次性密码账号的做法。
- **核验链接：** <https://docs.linuxserver.io/images/docker-openssh-server/>。
- **备注：** 页面可核验（2026-12-27）。计划写“默认容器 SSH 端口为 2222”：官方示例与参数表确实使用 `2222:2222` 并标注为 ssh port，但文档未逐字写“默认”；建议改为“官方示例/参数表使用 2222 端口”。动态文档页面，无固定出版年，按访问日期著录。

### [18] Docker Inc. — Networking in Compose

- **建议引用位置：** 第7章 ELab 的 Compose 隔离网络设计；第7章 9.6 自动化脚本的隔离约束。
- **可支撑的具体事实：**
  - 默认 Compose 网络中，每个服务容器加入默认网络，其他容器可通过**服务名**直接访问，服务名由内嵌 DNS 解析（无需手工配置 IP）。
  - 在网络上设置 `internal: true` 会创建一个不连接宿主机网络接口的网络，没有默认网关，不具备外部连通性，适用于应完全与外部隔离的服务。
- **核验链接：** <https://docs.docker.com/compose/how-tos/networking/>。
- **备注：** 页面标题为 Networking in Compose（Docker Docs）；页脚 © 2013–2026 Docker Inc.；动态文档，无固定出版年，按访问日期著录。计划 §9.3 的 `internal: true` 设计有原文依据。

---

## 五、备选补充：3 篇已核验的高相关论文（不编号）

> 以下 3 篇不计入 [1]–[18]，也不计入“14–18 条”主清单。如导师希望强化 NIDS 对抗攻击/防御的具体工作，可从下列论文中选 1–3 篇并入（并入后学术/技术类为 19–21 条；再加 4 篇政策类总数为 23–25 条，仍在计划 18–25 条范围内）。

### O1 Apruzzese et al.（2020）— Hardening Random Forest Cyber Detectors Against Adversarial Attacks

- **条目：** APRUZZESE G, ANDREOLINI M, COLAJANNI M, et al. Hardening Random Forest Cyber Detectors Against Adversarial Attacks[J]. IEEE Transactions on Emerging Topics in Computational Intelligence, 2020, 4(4): 427-439. DOI: 10.1109/TETCI.2019.2961157.
- **为什么相关：** 直接研究随机森林网络检测器对抗扰动的加固方法，并在数百万条标注网络流上实验，报告在对抗与非对抗场景下均具有较好鲁棒性。可与本文第4章 RF 基线和第6章 E4 防御形成直接对话。
- **建议引用位置：** 第6章 6.5「E4 对抗训练/防御设计」；第5章或第6章讨论树模型鲁棒性时。
- **核验链接：** DOI <https://doi.org/10.1109/TETCI.2019.2961157>；Crossref <https://api.crossref.org/works/10.1109/TETCI.2019.2961157>。
- **备注：** 核验时卷期 4(4): 427–439，2020 年 8 月；摘要未明确说明使用 CICIDS2017，不能写成“在 CICIDS2017 上验证”。

### O2 Yang et al.（2018）— Adversarial Examples Against the Deep Learning Based NIDS

- **条目：** YANG K, LIU J, ZHANG C, et al. Adversarial Examples Against the Deep Learning Based Network Intrusion Detection Systems[C]//MILCOM 2018 - 2018 IEEE Military Communications Conference (MILCOM). Piscataway, NJ: IEEE, 2018: 559-564. DOI: 10.1109/MILCOM.2018.8599759.
- **为什么相关：** 较早直接研究 NIDS 场景下深度神经网络对抗样本的工作，展示在**黑盒**（不知道目标模型内部信息）下也能生成有效对抗样本。可作为第6章威胁模型/迁移性观察的支撑。
- **建议引用位置：** 第6章 6.1「黑盒威胁模型」；第6章「迁移性/实际可行性」。
- **核验链接：** DOI <https://doi.org/10.1109/MILCOM.2018.8599759>；Crossref <https://api.crossref.org/works/10.1109/MILCOM.2018.8599759>。
- **备注：** 实验使用 NSL-KDD，数据集较旧；只能支持“NIDS 对抗样本可迁移/黑盒可行”的背景，不能直接当作 CICIDS2017 上的证据。

### O3 Pierazzi et al.（2020）— Intriguing Properties of Adversarial ML Attacks in the Problem Space

- **条目：** PIERAZZI F, PENDLEBURY F, CORTELLAZZI J, et al. Intriguing Properties of Adversarial ML Attacks in the Problem Space[C]//2020 IEEE Symposium on Security and Privacy (SP). Piscataway, NJ: IEEE, 2020: 1332-1349. DOI: 10.1109/SP40000.2020.00073.
- **为什么相关：** 形式化“问题空间”对抗攻击，提出变换约束、语义保持、对预处理的鲁棒性与合理性等约束，并讨论特征空间与问题空间的关系。可直接支撑本文 E3 的“受约束特征空间规避模拟”定位与局限性表述。
- **建议引用位置：** 第6章 6.1/6.5 说明“特征空间攻击 ≠ 可实现攻击”；第6章约束设计（不可随意改动特征、需保持语义与合法性）。
- **核验链接：** DOI <https://doi.org/10.1109/SP40000.2020.00073>；Crossref <https://api.crossref.org/works/10.1109/SP40000.2020.00073>。
- **备注：** 论文实验为 Android 恶意软件分类，不是 NIDS；仅作“问题空间/特征空间约束”的方法论引用，勿写成 NIDS 领域实证。

---

## 六、使用提醒

1. **编号按首次引用顺序**：本稿假设第1章先引用 [1]–[5]，第2章引用 [6]–[8]，第3章引用 [9]–[11]，第4章引用 [12]–[13]，第6章引用 [14]–[15]，第7章引用 [16]–[18]。若正文顺序不同，应以实际首次引用重排；重排时“支撑事实”可保持不变。
2. **作者格式**：外文作者姓全大写、名取首字母；4 位及以上作者（即“三人以上”）用 et al.；2–3 位作者全部列出。本表已按此处理。
3. **标点与类型**：参考文献用英文标点；[J] 期刊、[C] 会议、[R/OL] 报告、[EB/OL] 在线资源。访问日期均为 2026-12-27。如学校模板要求 [J/OL]、[C/OL] 等，按模板调整。
4. **出版地/出版者**：IEEE→Piscataway, NJ；ACM→New York, NY；SciTePress→Setúbal；NIST→Gaithersburg, MD。若学院模板不要求可删。
5. **“支撑事实”是改写提示，不是可直接照抄的引文**：引用时请用自己的话转述，避免大段直引；具体页码/章节如学校要求可再按原文补充。
6. **政策类文献不在本文件范围**：《网络安全法》《关键信息基础设施安全保护条例》《数据安全法》《个人信息保护法》由另一代理/文件核验，本文未重复，也不应把它们的编号占用为学术条目。
7. **改进版数据集本身是数据源，不是论文**：CNS 2022 页面（<https://intrusion-detection.distrinet-research.be/CNS2022/CICIDS2017.html>）与 GitHub 仓库（<https://github.com/GintsEngelen/CNS2022_Code>）可用于数据来源说明；若学校要求把它列为正式参考，可额外加一条 [EB/OL] 或脚注。本次为守住“14–18 条学术/技术类”上限，未将其编入 [1]–[18]。
8. **待核项：无。** 主编号 18 条均至少经 Crossref/OpenAlex/DOI 与官方页面交叉核验；MITRE、Nmap、LinuxServer、Docker 及 arXiv 采用官方在线页面与访问日期。
