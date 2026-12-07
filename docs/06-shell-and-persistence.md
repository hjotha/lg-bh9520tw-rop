# 06 — The root shell and optional post-exploitation persistence

## 1. The shell (the part that matters)

At **2026-12-06 20:03**, after two BE POSTs (20:01:40 and 20:02:41), TCP/2323 opened and returned a
root shell:

```text
/ # grep -E "Uid|Gid" /proc/self/status
Uid:    0       0       0       0
Gid:    0       0       0       0
/ # uname -a
Linux mtk8530 2.6.35 #2 PREEMPT Wed Dec 31 10:54:22 CST 2014 armv6l GNU/Linux
/ # ps | grep -E "telnetd|bdpprog"
  521 root ... bdpprog
  851 root ... sh -c /usr/sbin/telnetd -l /bin/sh -p 2323 -F
  852 root ... /usr/sbin/telnetd -l /bin/sh -p 2323 -F
```

- The chain is `system("/usr/sbin/telnetd -l /bin/sh -p 2323 -F")`.
- `system()` blocks, so the update/UI process (`bdpprog` 521) stays frozen; the shell is still usable.
- **No NAND/flash was written.** The rootfs stays read-only; the shell lives in RAM. A power cycle
  restores the player.
- The root shell has no login: port 2323 goes straight to `/bin/sh` as root. Keep it on a trusted LAN;
  do not expose it to the Internet.
- Repeat the exploit by re-running the fake CDN setup and the update check. The player does not need to
  be permanently modified.

## 2. Optional: app-triggered telnet/SSH

The shell is enough to explore the player. The author also experimented with a **manual app trigger**
so the services could be started from My Apps after a normal boot, without the fake CDN. This is
post-exploitation, optional, and it modifies data files on the TV. It is documented here because it was
part of the two-day work; it is **not required** for the ROP shell.

### 2.1 App manager facts

- My Apps list: `/mnt/appstore/contents/installed/fl_contentslist.xml`.
- Each app has `app_id`, icons, `app_type`, `storage`, `path`, `file_name`, `title`, `file_size`,
  `user_id`, `installed_date`.
- `app_type` values in the My Apps launcher (`MyApps_ma.swf`, AS2):
  - `1` FLASH: `/usr/local/Apps/application_launcher` (Stagecraft) loads the SWF;
  - `2` BROWSER: `/usr/local/browser/run7632` (not present on this 2011 model);
  - `3` PLEX: `/usr/local/bin/stagecraft` + `/usr/local/Apps/exec_plex.swf`;
  - `4` AIRPLAY_ENGINE: `executeAddonApp(basePath + subPath + appInfo.command, appID, false)` **direct**;
  - `8` GAIKAI: same direct path;
  - `5`/`7` return false.
- The native chain: `Application.executeAddonApp(path,args,flag)` → `libaddonhost` → `addon_mgr`
  (`/usr/local/bin/addon_mgr`) → `fork` + `execle(path,args)` **as root**.
- A new app created only with a directory and an XML entry is **not** enough: the manager validates
  the manifest/app_id/registration (NCG `manifest.xml`, `@@ [secchk]`, `uc_secret.xml`,
  `install.xml`/`installdone.xml`). A test app 990002 appeared in the launch bar but did not execute;
  after a boot the main list returned to 9 apps. Use a **registered** app slot (3392 Banker, 1077
  Constellation Story) instead of inventing an app id.

### 2.2 The 3392/Banker route

- 3392 was a registered preinstalled/test app (BankerProject.swf, 1,182,552 bytes, NCG).
- The original SWF was backed up as `BankerProject.swf.orig`.
- Replacing `3392/BankerProject.swf` with a 52-byte shell script and setting the list entry
  `app_type=4` made My Apps run the script as root via `addon_mgr`.
- The script started `/usr/sbin/telnetd -l /bin/sh -p 2323 -F &`.
- This was validated after a reboot: UID 0, telnetd 2323, no USB dependency.
- The Banker original was later restored; do not overwrite a user's app when a dedicated app is
  possible. Keep the `.orig` backup.

The shell script is data, not a SWF. It works because `app_type=4` bypasses the Flash player. The app
manager's My Apps path used the list app_type; the launch-bar path used a different store/auth path.

### 2.3 The 1077/Constellation Story + self-closing SWF route

The 3392 app was eventually restored to Banker. The author used the registered **1077 Constellation
Story** slot (original `ConstellationStory.swf.orig`) for the dedicated SSH app:

- `1077/ConstellationStory.swf` replaced by a patched `exec_plex.swf` (AS2) that calls
  `executeAddonApp("/mnt/appstore/contents/installed/1077/start.sh","",false)`.
- The patch was made with **JPEXS Free Flash Decompiler (ffdec)**; the original exec_plex is a Plex
  wrapper with an `init()` function. The call is placed in `frame_1/DoAction.as` after
  `app.setReady()`.
- A `setInterval` of 1.5 s calls `lge.apis.TVSystem.exit()` after the call. The app shows a black
  screen for ~1.5 s, starts the services and closes itself. Without the self-close the Plex SWF stayed
  black/frozen.
- `1077/start.sh` is **daemonized**: `dropbear` without `-F` and `telnetd` without `-F`; they create
  their own session and survive the app close. The final `ps` showed `dropbear 947 PPid 1`,
  `telnetd 949 PPid 1`, and the SSH child. The app was gone (no stagecraft); the daemons stayed.
- The SSH host key/authorized_keys and the root password hash are **your** values; they are not in this
  repository. Generate a host key with `dropbearkey`, add your public key to
  `/root/.ssh/authorized_keys`, and set your own root password (or use key-only auth). The example
  `poc/app/start.sh.example` shows the structure with placeholders.
- The script uses `/mnt/appstore/contents/installed/1077/dropbearmulti` and `host_key`; a static
  Dropbear 2020.81 ARMv5TE EABI build was used (bitfab). Any compatible static Dropbear works; the
  binary is not included (third-party).

### 2.4 The app manager / launcher quirks

- **My Apps** is the deterministic entry point: it uses the native installed-app record and does
  not run the launch-bar network check.
- The **launch bar** seemed unreliable at first: entries created by hand showed “authentication
  error” or “not connected to the internet”. Root cause (found on 2026-12-07): stale DNAT rules
  from the fake-CDN experiment redirected **all** TCP:80 traffic from the player to the now-dead
  lab port, so the launch-bar connectivity check failed. After deleting those rules the dock
  launched app 1077 normally. If the dock still fails, check for leftover redirects first; the LG
  store/login itself is dead and is only used for store features.
- The `MyAppListView.runApp` code shows a network popup when
  `StoreOpenApi.getNetworkConnected() == false` and (`appID == 1022` Social Center or
  `storageType == 36`); `LauncherBarView.runApp` checks only appID 1022. The 1077 SSH app is 1077,
  so the popup seen via the launch bar came from the failed connectivity check (the DNAT above).
- A test with `www.lge.com` in `/etc/hosts` and an AdGuard rewrite to the router did not change the
  native `getNetworkConnected()` check; the check is not a plain DNS/hosts lookup. Removing the
  port-80 redirect was the fix.
- The original Banker (3392) was restored; the 1077 Constellation Story original is backed up. The
  My Apps list ended with 10 apps (SSH + Banker + the 8 original web apps).
- A new app id (990002) is not registered; its files/XML alone do not execute. Do not mistake the
  launch-bar display for a working app.
- The dock reads `fl_launcherbar_contentslist.xml` **at boot**; edits only appear after a reboot,
  and the icon order determines the key sequence. The validated post-boot sequence with SSH as the
  third dock item was `HOME → DOWN → RIGHT ×2 → ENTER` (see `docs/11-remote-control-roap.md`).

### 2.5 Services and access

With the daemonized app:

```text
ssh root@<BLURAY_IP>          # use your own key/password
telnet <BLURAY_IP> 2323       # no login; root shell
```

The app starts both, closes itself, and the daemons persist until reboot. After a reboot, open
**My Apps → SSH** again. If the app/SWF or the app registration is not accepted, use the ROP path; it
does not depend on the app manager.

### 2.6 Rollback

- Restore `1077/ConstellationStory.swf.orig` / `.before-app.bak` / `.app_ssh.bak` and the list `.bak` files as applicable; restore
  `fl_contentslist.xml` from `.bak` files; restore the 3392 Banker original.
- Remove the daemons (`kill` the dropbear/telnetd) and reboot.
- The app manager/launch bar changes are data-only; the rootfs and NAND are untouched.

## 3. Security notes

- The app/SSH route gives a root shell with a password/key you choose; do not use a default/blank
  password. Key-only auth is preferable.
- The telnetd on 2323 has no authentication. Bind/allow it only on a trusted LAN; firewall it at the
  router if the LAN is shared.
- The ROP shell is RAM-only; the fake CDN/redirect setup is the real persistence of the exploit. Keep
  the lab server and redirect rules under your control.
- Do not publish your host keys, authorized_keys, root password hash, LAN addresses or raw PCAP.
