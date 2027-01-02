![Arash VPN: choose which apps and sites go through your proxy](docs/banner.png)

# Arash VPN

Arash VPN sends a computer through a SOCKS5 proxy, and lets you decide per app, domain, IP address, country, port and protocol what goes through the proxy, what goes direct and what is blocked. It is an open-source alternative to Proxifier that covers UDP as well as TCP. It is made for Windows, and also runs on Linux and macOS.

## Download

<a href="https://github.com/arashnm80/arash-vpn/releases/latest/download/arash-vpn.exe"><img src="docs/download.png" width="420" alt="Download for Windows"></a>

The button downloads the newest version. Open the downloaded file to start the app: there is nothing to install. Windows may say that it protected your PC, because the app is not code-signed. If you downloaded it from this page, choose **More info**, then **Run anyway**.

You also need a proxy, for example from [v2rayN](https://github.com/2dust/v2rayN) or PattN. Arash VPN does not include a server.

For other computers:

| Computer | Download |
| --- | --- |
| Windows 11 on ARM, such as Snapdragon laptops | [arash-vpn-windows-arm64.exe](https://github.com/arashnm80/arash-vpn/releases/latest/download/arash-vpn-windows-arm64.exe) |
| Mac with Apple silicon (M1 or later) | arash-vpn-macos-arm64, with [these steps](#linux-and-macos) |
| Mac with an Intel processor | arash-vpn-macos-amd64, with [these steps](#linux-and-macos) |
| Linux, 64-bit | [arash-vpn-linux-amd64](https://github.com/arashnm80/arash-vpn/releases/latest/download/arash-vpn-linux-amd64), with [these steps](#linux-and-macos) |
| Linux on 64-bit ARM, such as a Raspberry Pi | [arash-vpn-linux-arm64](https://github.com/arashnm80/arash-vpn/releases/latest/download/arash-vpn-linux-arm64), with [these steps](#linux-and-macos) |

![The rules page](docs/rules.png)

It is one executable of about 20 MB with no installer and no driver to set up. In the end-to-end test on Windows it used 54 MB of memory after moving 512 MB of data. The window is a small page shown by Edge, so nothing extra stays in memory while it is closed.

## Get started

1. [Download the app](#download).
2. Run it. Windows asks for administrator rights, which creating a network adapter needs. The file is not code-signed, so SmartScreen may warn you.
3. Add your SOCKS5 proxy and press **Test proxy**. The test tells you separately whether TCP and UDP work.
4. Choose where **Everything else** goes, add rules, and press **Connect**.

Closing the window leaves the app in the notification area. Click its icon there to show the window, and again to minimize it. Settings are in `%AppData%\ArashVPN\config.json`; a proxy password is stored there as plain text.

## Linux and macOS

Put the file name for your computer from the table above in place of `arash-vpn-linux-amd64`:

```bash
curl -fL -o arash-vpn https://github.com/arashnm80/arash-vpn/releases/latest/download/arash-vpn-linux-amd64
chmod +x arash-vpn
sudo ./arash-vpn
```

It prints an address: open that in a browser to get the same page as on Windows. Keep the address private, because whoever has it controls the app. The app runs until you press Ctrl+C or close the terminal.

On a Mac, download it with `curl` as above. macOS refuses to open the file if a browser downloaded it, because it is not signed by Apple.

Rules, statistics, shares, updates and recovery after crashes work as on Windows, but these parts are missing: the tray icon, **Start when I sign in**, and **Block traffic when the VPN is off**. So while the app is closed or restarting, traffic goes out directly. If the app is ended by force on a Mac and websites are no longer found, start and quit it once, or restart the Mac.

In rules, app names have no `.exe` here, for example `firefox`.

## Updates

The app looks for a new release once a day. When there is one, press **Update now** in the window, or **Update to …** in the tray menu. It downloads the new version (through your proxy if possible), checks it against the SHA-256 that GitHub publishes, replaces itself, restarts and reconnects.

This works without any setup if this repository is public. While it is private, create a [fine-grained token](https://github.com/settings/personal-access-tokens/new) limited to this repository with **Contents: Read-only**, and enter it under **Settings > GitHub access token**. It is stored as plain text in the settings file.

To publish a new version, open [the Build workflow](https://github.com/arashnm80/arash-vpn/actions/workflows/build.yml), press **Run workflow** and enter the version number. It is released only if all tests pass.

## Use it with PattN or v2rayN

Both work the same way; where these steps say PattN, v2rayN has the same settings. You can switch from one to the other while connected.

1. In PattN, choose **Clear system proxy**, and keep PattN's own **TUN mode off**. With the system proxy on, browsers talk to PattN directly and your rules never see their traffic. A browser with a **Go direct** rule would then use PattN too.
2. Make sure UDP is enabled in PattN's core settings.
3. In Arash VPN, add the proxy `127.0.0.1`, port `10808` (PattN's local mixed or SOCKS port; check it in PattN's settings).
4. If your server is reached by name rather than IP address, enter that name under **Server names used by the proxy program**. Without it, PattN may be unable to find its server again after a disconnect.

The program that provides a local proxy is detected and kept out of the tunnel, so its traffic does not loop. The same goes for the other cores in the `bin` folder of PattN or v2rayN, as some servers need two of them.

To send only some apps through PattN, set **Everything else** to **Direct** and add a **Use proxy** rule with those apps. For the opposite, set it to the proxy and add **Go direct** rules.

## Google Meet and other calls in Firefox and Zen

Calls use UDP. A browser's proxy setting only covers TCP, so call traffic goes around the proxy or fails, and browsers differ in how they recover. In the tunnel, both kinds of traffic of every app take the same route.

1. Follow the PattN steps above, and set any proxy inside Firefox or Zen to **No proxy**.
2. Add a **Use proxy** rule with `firefox.exe` and `zen.exe`.
3. Press **Test proxy**.
   - UDP works: leave **UDP traffic** at **Through the proxy**.
   - UDP fails: your server or its protocol does not carry UDP. Set **UDP traffic** to **Block**. Meet then switches to TCP at once instead of losing the call, with somewhat more delay.

If a browser should be direct but Meet does not work well on your direct connection, send only Meet through the proxy. Set any proxy inside that browser to **No proxy**, and add this rule above the browser's **Go direct** rule:

| Field | Value |
| --- | --- |
| What to do | Use proxy |
| Apps | `firefox.exe` |
| Domains | `meet.google.com`, `meet.turns.goog`, `workspace.turns.goog` |
| IP addresses | `142.250.82.0/24`, `74.125.250.0/24`, `74.125.247.128/32` |

These are the [addresses Google gives for Meet](https://knowledge.workspace.google.com/admin/meet/prepare-your-network-for-meet-meetings-and-live-streams).

## Rules

A connection takes the first rule that matches, from top to bottom. Within a rule, every filled-in condition must match, except that domains, IP addresses and countries count together: any one of them is enough.

| Condition | Examples |
| --- | --- |
| Apps | `firefox.exe`, `C:\Games\` (a folder), `C:\Tools\app.exe`, `steam*.exe` |
| Domains | `example.com` (with subdomains), `=example.com` (only that), `*.example.com`, `*ads*`, `geosite:netflix`, `geosite:category-ir` |
| IP addresses | `1.2.3.4`, `10.0.0.0/8`, `1.1.1.1-1.1.1.9` |
| Countries | where the server's address is registered |
| Ports | `443`, `8000-9000` |

Country and `geosite:` lists come from [sing-geoip](https://github.com/SagerNet/sing-geoip) and [sing-geosite](https://github.com/SagerNet/sing-geosite). They are downloaded when a rule first needs them, through your proxy if possible, and refreshed weekly.

## Block traffic when the VPN is off

This setting (a kill switch) stops traffic from leaving outside the tunnel while the app reconnects, updates, crashes or is closed, and after Windows restarts. It is off at first.

While it is on and the tunnel is off, only these get through: Arash VPN, the local program that provides your proxy, DHCP, IPv6 neighbour discovery, and your local network if **Keep the local network direct** is on. DNS to devices in the local network is blocked, because a router would pass the names on. Apps with a **Direct** rule are blocked too until you connect.

- **Before you turn it on**, enter your server under **Server names used by the proxy program** if it is reached by name. Those names, and no others, can then still be looked up while Arash VPN is running.
- **Turn on Start when I sign in and Connect at start** as well, or you will have no internet after a restart until you open the app.
- **Disconnect and Quit keep blocking.** To use the internet without the tunnel, press **Stop blocking** in the window or **Stop blocking traffic** in the tray menu. Do this before you delete the app.
- **Limits.** Programs inside WSL 2 and virtual machines have their own network path, which these filters may not cover.

If the app does not start, open PowerShell with **Run as administrator** and run this, with the path to your copy:

```powershell
C:\ArashVPN\arash-vpn.exe --unblock
```

If the app is gone or damaged, this script does the same without it:

```powershell
powershell -ExecutionPolicy Bypass -File "$env:APPDATA\ArashVPN\unblock.ps1"
```

## Connections and statistics

**Connections** lists what is open now and what closed recently. Click a heading to sort. **Group by** adds the list up per app, destination, rule, route or protocol; click a group to see its connections.

**Statistics** keeps daily totals for the last 90 days, per app, site, rule, route or day. Click a name to look into it, for example at the sites of one app. The totals are only stored on your computer, in `%APPDATA%\ArashVPN\statistics`. As they show which sites were used, you can delete them, or turn them off, under **Settings**. Shares and the direct proxy are not counted.

## Sleep, restarts and changing networks

The app repairs its connections by itself:

- **After sleep, or on another Wi-Fi or network adapter**, the tunnel moves over, and every share checks its connection at once and reconnects if needed.
- **If the tunnel stops working** while it seems connected, it is made again within about 20 seconds.
- **If the app crashes or is ended**, a small second process starts it again within seconds, connected if it was connected. That is why Task Manager shows two processes. The reason of a crash is in `%APPDATA%\ArashVPN\crash.log`. To end the app, use **Quit**.
- **After Windows restarts**, turn on **Start when I sign in** to have the app come back. It connects if it was connected before, and waits for PattN if that starts later.
- **After a power cut**, damaged settings are replaced by their last good copy.

For the moment until the app is back, traffic goes out directly, unless **Block traffic when the VPN is off** is on.

## Share your internet with a server

Under **Shares**, the app gives a server one of this computer's internet connections. It opens an SSH connection to the server and offers a proxy there, at `127.0.0.1` on the port you choose. Only the server itself can use it. The proxy leads to one of two exits:

- **Direct, without the VPN**: this computer's own internet connection, also while the tunnel is on. SOCKS5 and HTTP, TCP only.
- **Through a proxy** from your list, such as PattN. If that proxy stops, the share waits for it. It never uses the direct exit instead. Note that PattN's own routing settings can still send some sites direct.

For both exits on one server, add two shares with different ports. On the server:

```bash
curl --proxy socks5h://127.0.0.1:PORT https://example.com
```

What you need:

- The OpenSSH client that comes with Windows, and a key for logging in. A key with a passphrase must be loaded in the Windows **ssh-agent** service; on Linux and macOS, use a key without one. Jump hosts and passwords are not supported.
- If the server can only be reached through a SOCKS5 proxy, put that in `~/.ssh/config` as for `ssh` itself, for example `ProxyCommand nc -X 5 -x 127.0.0.1:10808 %h %p`. The app recognizes `nc`, `ncat` and `connect` with a SOCKS5 proxy without a password, and connects to the proxy itself instead of running the command. Other commands are not supported.
- **Server** can be a name from `~/.ssh/config`, `user@address`, or `ssh://user@address:port`.
- Connect once with `ssh` in a terminal first, to confirm the server's identity.
- A Linux server that allows port forwarding.

Shares run while the app is open, connected or not, and stop when you quit. A share reconnects when its connection drops, or when it stops carrying traffic. If an old SSH connection still holds the port on the server, the app ends that connection; if another program holds it, the app says so. When logging in as a user other than root, it can only end that user's own connections. A share does not start if its port would be open to other computers. Servers cannot reach this computer or its local network through a direct share.

If a share does not work, the page says what to check. SSH that you start yourself in a terminal follows your rules, unlike a share. If such a tunnel (`ssh -D`, `-L` or `-R`) or login fails while you are connected, add a **Go direct** rule with `ssh.exe` and `sshd.exe` at the top.

**Direct proxy on this computer**, on the same page, is a SOCKS5 and HTTP proxy for local apps that should always go direct. For Firefox, enter `127.0.0.1` and the port under **Settings, Network Settings, Manual proxy configuration**, as the HTTP proxy that is also used for HTTPS.

**Block traffic when the VPN is off** does not stop direct shares or the direct proxy.

## Good to know

- **DNS.** Windows looks names up in one shared service, so a lookup cannot be tied to an app. Lookups go through the proxy when **Everything else** does, and through your normal DNS when it is **Direct**. Rules with domains and no apps override that for their domains.
- **DNS tunnel apps.** An app that carries its traffic inside DNS queries must reach the DNS servers it asks. Give it a **Go direct** rule and turn on **Send this app's DNS directly**. This covers all its queries to public DNS servers, whatever else the rule lists, and your internet provider can see them. Other apps' DNS is not affected.
- **Encrypted names.** Domains are recognised from DNS, TLS, HTTP and QUIC. A browser that uses its own encrypted DNS together with Encrypted Client Hello can hide them; app, IP and country rules still work.
- **If the proxy stops** while you are connected, proxied traffic fails; it does not fall back to your normal connection. If you quit the app, traffic goes direct again, unless you turn on **Block traffic when the VPN is off**.
- **Ping** does not go through SOCKS5, which only carries TCP and UDP.
- **Applying changed rules** reconnects, so running downloads and calls are interrupted.

## Build and test

You need Go 1.27 or later.

```bash
GOOS=windows CGO_ENABLED=0 go build -tags with_gvisor -trimpath -ldflags "-s -w -checklinkname=0 -H=windowsgui" -o dist/arash-vpn.exe .
```

`cmd/e2e` runs a built executable against a stand-in SOCKS5 server with real TCP and UDP traffic. It needs administrator rights and takes over the network while it runs. GitHub Actions runs it on Windows for every push. The engine also runs on Linux, for development.

| Path | Contents |
| --- | --- |
| `internal/config` | settings, validation, rule syntax |
| `internal/engine` | turns settings into engine options, runs the tunnel |
| `internal/killswitch` | Windows filters that block traffic outside the tunnel |
| `internal/share` | shares over SSH, the direct proxy |
| `internal/platform` | Windows calls: processes, start at sign-in, system proxy |
| `internal/server` | local control API and the window |
| `internal/desktop` | notification-area icon |

After changing `winres/`, run `go run github.com/tc-hib/go-winres@v0.3.3 make --arch amd64,arm64`.

## Licence

GPL-3.0-or-later. The tunnel is built on [sing-box](https://github.com/SagerNet/sing-box) (GPL-3.0-or-later) and Wintun. This project is not associated with sing-box or Proxifier.
