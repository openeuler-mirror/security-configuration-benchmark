# openEuler 2403 安全基线加固指南

> 适用对象：使用 scap-security-guide（standard profile）对 openEuler 2403 执行
> `oscap xccdf eval --remediate` 自动加固后，仍存在 fail / error 检查项的环境。
>
> 本清单经多环境实测验证，自动加固后典型遗留为 **23 fail + 20 error，合计 43 项**，
> 逐项列明类型、失败原因与加固方法（可直接拷贝执行的命令）；
>
> - **fail** = 检测不合规且未被自动修复，需手动加固
> - **error** = fix 脚本非零退出（加固未必失败，脚本可能已部分生效），需按下述根因处置后重新扫描

---

执行检查一次，执行自动化加固一次

**前置**：首次自动加固后，环境已不允许 root 登录，为了方便测试，建议先改回：

```bash
vim /etc/ssh/sshd_config   
PermitRootLogin yes
systemctl restart sshd
```

## 第一节 需要手动加固

1. audit 相关条目 （audit_rules_successful_file_modification_*）
失败原因：fix 写规则后 `augenrules --load` 提示 `Rule exists`，加固中止，自动化加固失败。
修复方法：
```bash
auditctl -D && augenrules --load
```

2. audit time （`audit_rules_time_adjtimex` / `audit_rules_time_clock_settime` / `audit_rules_time_settimeofday`）
失败原因：`/etc/audit/rules.d/` 下没有任何 time-change 规则
修复方法（先写规则再全量重载；**必须在 audit_rules_immutable 之前做**，否则 `-e 2` 后无法再改规则）：

```bash
cat > /etc/audit/rules.d/50-time-change.rules <<'EOF'
-a always,exit -F arch=b32 -S adjtimex -S settimeofday -k time-change
-a always,exit -F arch=b64 -S adjtimex -S settimeofday -k time-change
-a always,exit -F arch=b32 -S clock_settime -F a0=0x0 -k time-change
-a always,exit -F arch=b64 -S clock_settime -F a0=0x0 -k time-change
EOF
auditctl -D && augenrules --load
auditctl -l | grep -E 'adjtimex|settimeofday|clock_settime'
```

3. crypto 策略（`crypto_policy_disables_insecure_algos`）

```bash
cp -a /usr/share/crypto-policies/policies/DEFAULT.pol /etc/crypto-policies/policies/DEFAULT.pol
# 2) ssh_etm 原行 1 -> 0
sed -i 's/^ssh_etm *= *.*/ssh_etm = 0/' /etc/crypto-policies/policies/DEFAULT.pol
# 3) mac 行去掉弱算法 HMAC-SHA1
sed -i -E '/^mac[[:space:]]*=/ {s/HMAC-SHA1,//g; s/,HMAC-SHA1//g}' /etc/crypto-policies/policies/DEFAULT.pol
# 4) 三个 SSH back-end 逐行列出禁用 CHACHA20-POLY1305
cat >> /etc/crypto-policies/policies/DEFAULT.pol <<'EOF'
cipher@libssh = -CHACHA20-POLY1305
cipher@openssh-client = -CHACHA20-POLY1305
cipher@openssh-server = -CHACHA20-POLY1305
EOF
update-crypto-policies --set DEFAULT
update-crypto-policies --show
grep -E 'ssh_etm|CHACHA20' /etc/crypto-policies/state/CURRENT.pol
```

4. rsyslog 日志轮转（`configure_rsyslog_log_rotate`）
失败原因：rsyslog 日志轮转策略缺失。
修复方法：

```bash
cat > /etc/logrotate.d/rsyslog <<'EOF'
/var/log/messages /var/log/secure /var/log/maillog /var/log/spooler {
    weekly
    rotate 4
    maxage 30
    size 10M
    compress
    missingok
    notifempty
    sharedscripts
    postrotate
        /usr/bin/systemctl kill -s HUP rsyslog.service >/dev/null 2>&1 || true
    endscript
}
EOF
logrotate -d /etc/logrotate.d/rsyslog 2>&1 | tail -5
```

5. rsyslog 远程转发（`rsyslog_remote_loghost_openeuler`）
失败原因：未配置远程日志转发。
修复方法（**只需填一个日志服务器 IP**；若环境里已有记录，可从现有配置读取：
`grep -rhoE '(@@?)[0-9a-zA-Z.-]+' /etc/rsyslog.conf /etc/rsyslog.d/*.conf`。
**严禁写本机地址**，自转发循环实测 3.5h 写满数十 GB）：

```bash
LOGHOST=<日志服务器 IP>   # 改成日志服务器 IP，若环境里已有记录，可从现有配置读取：`grep -rhoE '(@@?)[0-9a-zA-Z.-]+' /etc/rsyslog.conf /etc/rsyslog.d/*.conf`
ip -o -4 addr show | awk '{print $4}' | cut -d/ -f1 | grep -qx "$LOGHOST" \
  && echo "拒绝：$LOGHOST 是本机地址，自转发会写满磁盘" \
  || { printf '*.* @@%s:514\n' "$LOGHOST" > /etc/rsyslog.d/remote.conf
       systemctl restart rsyslog
       ss -tn | grep ':514'; }
```

6. rsyslog TCP 接收（`rsyslog_accept_remote_messages_tcp`）
失败原因：本机未启用 imtcp 514 接收（仅本机承担日志服务器角色时需要）。
修复方法：

```bash
cat > /etc/rsyslog.d/imtcp.conf <<'EOF'
$ModLoad imtcp
$InputTCPServerRun 514
EOF
systemctl restart rsyslog
ss -tln | grep ':514'
```

7. rsyslog UDP 接收（`rsyslog_accept_remote_messages_udp`）
失败原因：本机未启用 imudp 514 接收（仅本机承担日志服务器角色时需要，协议为 udp）。
**写法注意**：检查脚本要求 legacy 写法为 `$InputUDPServerRun`，但该指令在 rsyslog v8 已无效
（`rsyslogd -N1` 报 invalid or yet-unknown config file command）；而 v8 合法的 `$UDPServerRun`
又不被检查匹配。**必须用 RainerScript 写法**，rsyslog 与检查两侧都通过。
修复方法：

```bash
cat > /etc/rsyslog.d/imudp.conf <<'EOF'
module(load="imudp")
input(type="imudp" port="514")
EOF
systemctl restart rsyslog
ss -uln | grep ':514'
```

8. 关键文件最小权限（`file_permission_minimum`）
失败原因：关键文件权限宽于最小基线。
修复方法：

```bash
chmod 644 /etc/passwd /etc/group /etc/passwd- /etc/group- /etc/shells
chmod 000 /etc/shadow /etc/gshadow /etc/shadow- /etc/gshadow-
chmod 600 /etc/ssh/sshd_config /etc/security/opasswd /boot/grub2/grub.cfg
[ -e /boot/efi/EFI/openEuler/grub.cfg ] && chmod 700 /boot/efi/EFI/openEuler/grub.cfg
chmod 750 /var/log/audit
chmod 640 /etc/audit/auditd.conf /etc/audit/audit.rules
chmod 600 /etc/ssh/ssh_host_*_key
chmod 644 /etc/ssh/ssh_host_*_key.pub
chmod 640 /var/log/audit/* /etc/audit/rules.d/*
chmod 750 /usr/sbin/auditctl /usr/sbin/auditd /usr/sbin/aureport /usr/sbin/ausearch /usr/sbin/autrace /usr/sbin/augenrules
```

9. 不必要文件系统禁载（`removed_unnecessary_file_mount`）
失败原因：cramfs/hfs/udf/overlay 等 15 种不必要文件系统驱动未禁载。
**血的教训（ARM 环境实测起不来）**：黑名单**严禁**包含根文件系统与在挂载文件系统（UEFI 的 /boot/efi 是 vfat），否则重启后挂不上根/卡 emergency。下方命令**生成时自动剔除**根 fstype 与所有在挂载 fstype，不是事后打印警告。
修复方法：

```bash
# 生成黑名单：自动跳过根文件系统与任何在挂载的文件系统（含 /boot/efi 的 vfat）
rootfs=$(findmnt -n -o FSTYPE /)
for fs in cramfs freevxfs jffs2 hfs hfsplus squashfs udf vfat fat msdos nfs ceph fuse overlay xfs; do
  [ "$fs" = "$rootfs" ] && continue                                  # 根文件系统不禁
  [ "$fs" = fat ] && findmnt -rn -t vfat >/dev/null 2>&1 && continue # vfat 在挂载时 fat 不禁（vfat 依赖 fat）
  findmnt -rn -t "$fs" >/dev/null 2>&1 && continue                   # 在挂载的不禁
  echo "install $fs /bin/true"
done > /etc/modprobe.d/unnecessary-fs.conf
# 核对：根 fstype 与 vfat/fat 不能出现在 conf 里
cat /etc/modprobe.d/unnecessary-fs.conf
grep -qE "^install ($rootfs|vfat|fat) " /etc/modprobe.d/unnecessary-fs.conf && echo "危险：根或vfat被禁载！" || echo "OK"
```

10. 安装 aide（`package_aide_installed`）
失败原因：aide 无自动修复脚本，全新环境未安装。
修复方法：

```bash
dnf install -y aide
```

11. 初始化 aide 数据库（`aide_build_database`）
失败原因：aide 数据库未初始化。
修复方法：

```bash
aide --init && mv /var/lib/aide/aide.db.new.gz /var/lib/aide/aide.db.gz
```

12. haveged（`service_haveged_enabled`）
失败原因：fix 执行时 haveged 未安装，enable 失败。
修复方法：

```bash
dnf install -y haveged && systemctl enable --now haveged
systemctl is-active haveged && systemctl is-enabled haveged
```

13. 嗅探工具移除（`network_sniffing_tools`）
失败原因：wireshark/netcat/tcpdump/nmap 等嗅探工具在装。
修复方法：

```bash
rpm -qa | grep -iE '^(wireshark-|netcat-|tcpdump-|nmap-|ethereal-)'
rpm -e --test tcpdump 2>&1 | head 
dnf remove -y tcpdump nmap wireshark 2>&1 | tail -3
```

14. 调试工具移除（`debugging_tools`）
失败原因：strace/gdb/perf 等调试工具在装。
修复方法：

```bash
rpm -qa | grep -xE 'strace|gdb|gdb-headless|perf|binutils-extra|appict|kmem_analyzer_tools'
rpm -e --test strace gdb perf 2>&1 | head
dnf remove -y strace gdb perf
```

15. 编译工具移除（`development_and_compilation_tools`）
失败原因：gcc/make/flex 等编译工具在装。
修复方法：

```bash
rpm -qa | grep -xE 'gcc|gcc-c\+\+|cpp|mcpp|flex|cmake|make|rpm-build|binutils-extra|elfutils-extra|llvm|rpcgen|libtool'
rpm -e --test gcc gcc-c++ cpp flex cmake llvm elfutils-extra 2>&1 | head
dnf remove -y gcc gcc-c++ cpp flex cmake llvm rpcgen libtool elfutils-extra
```

16. 账号 last-change（`accounts_password_last_change_is_in_past`）
失败原因：账号 last-change 时间戳晚于当前日期（时钟回拨残留）。
修复方法：

```bash
chage -d $(( $(date +%s)/86400 - 1 )) root
chage -l root | head -2
```

17. GRUB2 口令（`grub2_uefi_password`；legacy/BIOS 环境对应 `grub2_password` 条目）
失败原因：无自动修复路径，需手动写入 PBKDF2 密文。
修复方法：

```bash
# 1) 生成密文（交互输入两次口令，复制输出形如 grub.pbkdf2.sha512.10000.XXXX...）
grub2-mkpasswd-pbkdf2
# 2) 写入 UEFI 侧（把 <密文> 替换为上一步输出）
printf 'GRUB2_PASSWORD=<密文>\n' > /boot/efi/EFI/openEuler/user.cfg
chmod 600 /boot/efi/EFI/openEuler/user.cfg
# 3) legacy 侧同步写入（legacy/BIOS 环境此文件即检测目标）
cp /boot/efi/EFI/openEuler/user.cfg /boot/grub2/user.cfg
```

18. SELinux 域收敛（`selinux_confinement_of_daemons`）
失败原因：存在 unconfined_service_t 进程；irqbalance 因 unit 经 bin_t 包装器 exec 导致域转换断链。
修复方法：

```bash
ps -eZ | grep unconfined_service_t
mkdir -p /etc/systemd/system/irqbalance.service.d
cat > /etc/systemd/system/irqbalance.service.d/exec.conf <<'EOF'
[Service]
Type=simple
ExecStart=
ExecStart=/usr/sbin/irqbalance --foreground --hintpolicy=subset
EOF
systemctl daemon-reload
systemctl stop irqbalance
pkill -x irqbalance
systemctl start irqbalance
# 核对：irqbalance 只在 irqbalance_t 域，且全机无 unconfined_service_t 残留
ps -eZ | grep -E 'irqbalance|unconfined_service_t'
```

19. sshd 监听管理口（`sshd_configure_correct_interface`）
失败原因：sshd 未限定监听管理口地址。
修复方法（地址自动取**当前 SSH 连接的服务端地址**即管理链路地址，避免 hostname -I 取到
业务网卡；幂等：先删旧 ListenAddress 行再写入唯一一条）：

```bash
LOCAL_IP=""
[ -n "$SSH_CONNECTION" ] && read -r _ _ LOCAL_IP _ <<< "$SSH_CONNECTION"
is_local() { ip -o -4 addr show | awk '{print $4}' | cut -d/ -f1 | grep -qx "$1"; }
is_local "$LOCAL_IP" || LOCAL_IP=$(ip route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}')
is_local "$LOCAL_IP" || LOCAL_IP=$(hostname -I | awk '{print $1}')
echo "将绑定: $LOCAL_IP"
sed -i -E '/^[[:space:]]*ListenAddress[[:space:]]+/d' /etc/ssh/sshd_config
printf 'ListenAddress %s\n' "$LOCAL_IP" >> /etc/ssh/sshd_config
sshd -t && systemctl restart sshd
ss -tln | grep ':22 '
# 新开终端验证能再连上，确认后才关闭当前会话
```

20. sshd 登录白名单（`sshd_limit_user_access`）
失败原因：未配置登录白名单。
修复方法（**清单必须包含当前管理账号，防止管理通道锁死**——下方命令自动取当前登录账号，
多个账号以空格分隔追加；114 用例为 `AllowUsers root`）：

```bash
# 幂等：已在白名单中则跳过，避免重复执行追加重复行
grep -qE "^[[:space:]]*AllowUsers([[:space:]]+[^[:space:]]+)*[[:space:]]+$(whoami)([[:space:]]|$)" /etc/ssh/sshd_config \
  || printf '\nAllowUsers %s\n' "$(whoami)" >> /etc/ssh/sshd_config
sshd -t && systemctl restart sshd
grep -n '^[[:space:]]*AllowUsers' /etc/ssh/sshd_config
```

21. root 本地登录限制（`disable_root_accessing_system`）
失败原因：system-auth 缺 pam_access 约束，root 可自 tty1 本地登录。
修复方法：

```bash
cp -a /etc/pam.d/system-auth /root/system-auth.bak.$(date +%s)
awk '/^account[[:space:]]+sufficient/ && !d {print "account required pam_access.so"; d=1} {print}' \
  /etc/pam.d/system-auth > /etc/pam.d/system-auth.new && mv /etc/pam.d/system-auth.new /etc/pam.d/system-auth
grep -q '^-:root:tty1' /etc/security/access.conf || echo '-:root:tty1' >> /etc/security/access.conf
grep -n 'pam_access' /etc/pam.d/system-auth
```

22. faillock deny（`accounts_passwords_pam_faillock_deny`）
失败原因：加固脚本缺陷
修复方法：

```bash
# 1) password-auth 的 account 段 pam_unix.so 行后插入 pam_faillock.so
grep -q '^account required pam_faillock.so' /etc/pam.d/password-auth || \
  awk '/^account[^#]*pam_unix.so/ && !d {print; print "account required pam_faillock.so"; d=1; next} {print}' \
    /etc/pam.d/password-auth > /etc/pam.d/password-auth.new && mv /etc/pam.d/password-auth.new /etc/pam.d/password-auth
# 2) 显式写入 deny 值
if grep -qE '^\s*deny\s*=' /etc/security/faillock.conf; then
  sed -i -E 's/^\s*deny\s*=.*/deny = 3/' /etc/security/faillock.conf
elif grep -qE '^\s*#\s*deny\s*=' /etc/security/faillock.conf; then
  sed -i -E 's/^\s*#\s*deny\s*=.*/deny = 3/' /etc/security/faillock.conf
else
  echo 'deny = 3' >> /etc/security/faillock.conf
fi
# 去重
awk '/^[[:space:]]*deny[[:space:]]*=/{if(d){next}else{d=1}} {print}' \
  /etc/security/faillock.conf > /tmp/faillock.conf.new && mv /tmp/faillock.conf.new /etc/security/faillock.conf
# 3) 核对
grep -n 'pam_faillock.so' /etc/pam.d/system-auth /etc/pam.d/password-auth
grep -vE '^\s*#|^\s*$' /etc/security/faillock.conf
```

23. faillock unlock_time（`accounts_passwords_pam_faillock_unlock_time`）
失败原因：结构缺陷同第 22 条（password-auth account 段缺 pam_faillock.so）；
修复方法：

```bash
# 1) password-auth 的 account 段 pam_unix.so 行后插入 pam_faillock.so
grep -q '^account required pam_faillock.so' /etc/pam.d/password-auth || \
  awk '/^account[^#]*pam_unix.so/ && !d {print; print "account required pam_faillock.so"; d=1; next} {print}' \
    /etc/pam.d/password-auth > /etc/pam.d/password-auth.new && mv /etc/pam.d/password-auth.new /etc/pam.d/password-auth
# 2) 显式写入 unlock_time = 300
if grep -qE '^\s*unlock_time\s*=' /etc/security/faillock.conf; then
  sed -i -E 's/^\s*unlock_time\s*=.*/unlock_time = 300/' /etc/security/faillock.conf
elif grep -qE '^\s*#\s*unlock_time\s*=' /etc/security/faillock.conf; then
  sed -i -E 's/^\s*#\s*unlock_time\s*=.*/unlock_time = 300/' /etc/security/faillock.conf
else
  echo 'unlock_time = 300' >> /etc/security/faillock.conf
fi
# 4) 核对
grep -n 'pam_faillock.so' /etc/pam.d/system-auth /etc/pam.d/password-auth
grep -vE '^\s*#|^\s*$' /etc/security/faillock.conf
```

24. 分区 nodev（`mount_nodev_mode_partitions`）
失败原因：分区缺 nodev 挂载选项。
修复方法（**remount 立即生效，当次扫描即 pass**；fstab 持久化用于防止重启后丢失，
重启只为验证持久化生效，非本条必需）：

```bash
# 1) 运行态立即生效（非独立挂载点自动跳过）
for m in /tmp /dev/shm /home /var /var/tmp /var/log /var/log/audit; do
    if findmnt -n "$m" >/dev/null 2>&1 && ! findmnt -n -o OPTIONS "$m" | tr ',' '\n' | grep -qw nodev; then
        mount -o remount,nodev "$m"
    fi
done
# 2) fstab 持久化：对 1) 涉及的挂载点，把第四列选项补上 nodev，示例（/home）：
sed -i "\|/home|s|defaults|defaults,nodev|" /etc/fstab
```

### 需要重启的

25. IMA（`ima_verification`，**必须重启才生效**）
失败原因：grubby 内核参数需重启生效，remediate 后 fail 为未重启中间态
修复方法：

```bash
grubby --update-kernel=ALL --args="integrity=1 ima_policy=tcb"
grubby --info=ALL | grep args
reboot
# 重启后确认
cat /proc/cmdline   # 应能看到 integrity=1 ima_policy=tcb
```

### 最后一步（非重启项，但执行之后无法再进行audit规则的修改，建议最后进行加固）

26. audit 规则不可变（`audit_rules_immutable`）
失败原因：`/etc/audit/rules.d/*.rules` 中缺 `-e 2` 行（运行时 `auditctl -s` 的 enabled=1），OVAL 只匹配规则文件中的 `-e 2`。
修复方法（**必须放在所有 audit 规则加载完之后**；写入后本次开机不能再改 audit 规则）：

```bash
# 1) 先确认前面所有 audit 规则已加载（规则数与 rules.d 内容应一致）
auditctl -l | wc -l
# 2) 写入不可变标记并立即生效
printf -- '-e 2\n' > /etc/audit/rules.d/99-finalize.rules
auditctl -e 2
# 3) 核对（enabled 应为 2）
auditctl -s | grep -i enabled
grep -rn '^-e 2' /etc/audit/rules.d/
```

## 重启后需要重新执行自动化加固脚本（防火墙相关失败等，重新执行加固脚本可解决）

重新加固后，本指导最开始修改的 PermitRootLogin 字段被改成 yes，符合扫描预期，如果想要生效，还需要手动执行

systemctl restart sshd
