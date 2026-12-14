---
title: "记一次解除 Qin1s+ 限制安装软件并 root 的过程"
author: "yin"
date: 2026-12-13 21:19:00
tags:
  - Android
  - 教程
description: 本来只想解除限制并 root 一下，结果因为抄教程和 magisk64 绕了一圈。
---

*本文技术部分多站在大佬们与 agent 的肩膀上，如有错误请指出*

## 使用到的文件：

- [[MX]Qin1s+221@XDA.7z](https://www.yhcres.top/03-%E5%AD%A6%E4%B9%A0%E6%9C%BA%E3%80%81%E5%AE%B6%E6%95%99%E6%9C%BA%E3%80%81%E5%AD%A6%E7%94%9F%E5%8D%A1%E3%80%81%E5%AD%A6%E7%94%9F%E5%B9%B3%E6%9D%BF%E3%80%81%E5%84%BF%E7%AB%A5%E6%89%8B%E6%9C%BA/%E5%A4%9A%E4%BA%B2/%E5%A4%9A%E4%BA%B2%201S+/%E9%99%8D%E7%BA%A7%20%20%E6%95%91%E7%A0%96/[MX]Qin1s+221@XDA.7z)
- [SPD_Research_Tool_R23.19.3301.zip](https://moxiaoxi233.lanzoui.com/ibrlYwh7e8d)
- [已修补的 boot 及 magisk v22.1](https://nekoyin.lanzouc.com/b007v1mhje)（密码：7clz，boot 取自 2.2.1 的 XDA 包）

## 教程

如果你不想看研究日志，只想知道方法，那么你应该：

- **完整** 看完 [多亲1s+折腾指南！附清除锁屏密码教程 - MoXiify's Blog](https://note.moxiify.cn/post/Vol_03_about_duoqin1sp)
- 根据其中的 `降级/救砖篇` 内容刷入 `[MX]Qin1s+221@XDA.7z`（2.2.1 的 XDA 版）解压出的 `[MX]Qin1s+221@XDA.pac`

  > **注意：此过程可能使你的设备变砖！**
  >
  > 我是从 2.x 降级过来的，因此 **不确定 1.x 直接刷是否可行**，1.x 请谨慎刷入

- 如果上一步成功，使用 `ResearchDownload` 刷入修补过的 boot，如果不想使用我提供的 boot 后文会说明方法
  - 先加载 2.2.1 的线刷包，方法同上
  - 点击页面从左向右的第二个图标
    ![ResearchDownload 界面左侧第二个齿轮图标](https://cdn.nodeimage.com/i/MCJkEOcnjdCC7CKLM27tcAY68oSIp1Ba.webp)
  - 在打开的页面中双击 `Select All Files`，此时应该保留 `FDL1` 和 `FDL2` 的选择
  - 单独勾上 `boot`
  - 三击 `boot` 于 `FileName` 栏最右下角的三个点，选择修补过的 boot
    ![双击 boot 后在 FileName 栏选择修补过的 boot](https://cdn.nodeimage.com/i/n0DV0DqZ72eK7509YqQFZU1AEFmbWIej.webp)
  - 此时应该像这样，文件名改变
    ![文件名改变后的界面](https://cdn.nodeimage.com/i/bpC07aeT5muBtgYKvI0eajvSgtGnH92j.webp)
  - 点击 ok 刷入
  - 如果你不想使用我提供的已修补 boot：
    在 `SPD_Research_Tool_Rxxx\ImageFiles\_DownloadFilesxxx` 中找到 `boot.img`，这时你大概就知道接下来怎么做了

- 重启以后安装 Magisk 22.1，也是最后一个支持 Android 4.4 的大版本，如果 Magisk 可用，恭喜
  ![Magisk 可用](https://cdn.nodeimage.com/i/URQrIbl1K87GipvwfVx21Wi2Srz2tmSX.webp)

---

## 研究日志

首先还是使用对科技侧搜索结果比较好的 bing，得到了这篇文章教程：
[多亲1s+折腾指南！附清除锁屏密码教程 - MoXiify's Blog](https://note.moxiify.cn/post/Vol_03_about_duoqin1sp)

跟着教程走，首先碰到了和评论区一样的进 rec 后是红色×的问题，当时版本号是 2.x 最新，尝试使用 `ResearchDownload` 刷 `2.2.1@xda` 的包降级后遂解决

同时一样出现了评论区中导入 rec 时出现大量 `none devices` 的问题，结论是只要最后 rec 成功进去了就不用管，推测是脚本中 `Detect Qin1s+` 的命令引起的，用 agent 检查了一下目录中的 `Detect.exe`，基本上就是一个检测设备的 adb 是否连上的小东西，如果没有设备就会持续输出 `none devices`，emm……不是很理解为什么前面还是能工智人确认，到这里就是自动检查（评论区那哥们真的以为刷不进去是 none devices 的问题)

<details>
<summary>关于 Detect.exe 的分析</summary>

> Detect.exe 我反汇编看了，8.7KB，逻辑很简单。它用 popen 反复执行 adb devices，把输出抓回来，在里面搜命令行参数传进来的字符串，也就是 Qin1s+。搜到了就打印 connected successed 退出，搜不到就打印当前时间戳加 none devices，然后立刻再跑一遍。说白了就是个等设备上线的轮询器，确认手机在 recovery 模式下 adb 通了，bat 才敢发 reboot recovery。

</details>

但是经历以上种种后从 rec 刷完卡刷包后重启会卡在一屏（貌似这台设备也没有二屏的说法？），原因没查，猜测教程的破解包对 2.x 不适用

![刷完卡刷包](https://cdn.nodeimage.com/i/jkykkCNvH96mE02aqYTNuQReWLfhW8PM.webp)

成功用 `2.2.1@xda` 的包救砖，这时才想到都有包了，提取出 boot 和 system 拆包破解完再刷回去就好了，还看教程干嘛？遂放弃教程

然而在解包后发现 `ro.sys.appinstallwhitelist` = `false`，wdf?? 但是回过来一想也很合理，毕竟都出自于 xda 了包不可能什么都没改对吧？

于是习惯性把 boot.img 丢 magisk app 里 patch 再 fastboot flash boot，但是刷不进去，卡在了 fetching super，很奇怪......因为 rec 是能刷进去的

所以用 ResearchDownload 单独刷了一下 boot，但是别急还有第二关，重启后 magisk app 显示无法获取到 root，嗯？

遂查询可能原因，发现 magiskinit 运行时选择 magisk64 而非 32：

```
C:\work\adb>adb shell "/sbin/magisk32 -v"
No daemon is currently running!

C:\work\adb>adb shell "/sbin/magisk64 -v"
/system/bin/sh: /sbin/magisk64: not executable: magic 7F45
```

### 啊？

毫无头绪，依然求助 bing……

> 核心原因在于 magisk 在 patch 镜像时，默认根据当前宿主机的 cpu 架构，将对应架构的二进制文件（magiskinit 等）注入到 boot.img 中。如果在 64 位设备上直接修补 32 位设备的 boot.img，生成的新镜像里会包含 64 位（arm64-v8a） 的可执行文件。

原谅我是刷机小登，加上现在都是 arm64 的设备了真不知道这个事...

由于手头没别的 32 位设备了，加上用多亲自己 patch 出来的镜像不知道为什么 mtp 连到电脑上读不出来，所以转而让 agent 使用 magiskboot 中 `boot_patch.sh` 的逻辑重新修补了一遍 boot，再用 ResearchDownload 刷一遍 boot，重启，到此结束

挺抽象的...
