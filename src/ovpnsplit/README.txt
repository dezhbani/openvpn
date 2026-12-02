ovpnsplit -- per-application split tunneling for OpenVPN on Windows
===================================================================

What it does
------------
  --split-tunnel-app C:\path\to\app.exe     (repeatable, absolute paths)

Only the listed programs use the VPN. Every other program is redirected by a
WFP bind-redirect callout (this driver) to the physical adapter, so its traffic
does not enter the VPN. Windows cannot do this from user mode, hence the driver.

Requirements
------------
* The VPN must hold the default route (redirect-gateway def1 in the config);
  the driver moves the *other* programs off it.
* openvpn.exe must run elevated (the driver device is SYSTEM/Administrators
  only). The interactive-service path is NOT wired up for this option.
* One openvpn.exe instance owns the driver at a time (a second one gets
  STATUS_DEVICE_BUSY).
* If openvpn.exe exits or crashes the driver drops the configuration and
  everything goes through the VPN again.

Build (not done/verified in this repository)
--------------------------------------------
Needs Visual Studio + the Windows Driver Kit (WDK).
1. Open ovpnsplit.vcxproj in VS, or:
     msbuild ovpnsplit.vcxproj /p:Configuration=Release /p:Platform=x64
   Output: x64\Release\ovpnsplit.sys
2. Sign it (test-signing for development: bcdedit /set testsigning on;
   production needs an attestation-signed build).

Install for a test
------------------
  sc create OvpnSplit type= kernel binPath= C:\path\ovpnsplit.sys
  sc start OvpnSplit

Then, in the OpenVPN config:
  redirect-gateway def1
  split-tunnel-app C:\Program Files\Mozilla Firefox\firefox.exe
