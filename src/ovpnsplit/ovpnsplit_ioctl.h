/*
 *  OpenVPN per-application split tunneling -- shared driver/user-mode interface
 *
 *  This program is free software; you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License version 2
 *  as published by the Free Software Foundation.
 *
 * Included by both the kernel driver (src/ovpnsplit/ovpnsplit.c) and by
 * openvpn.exe (src/openvpn/splitapp.c).  Include <winioctl.h> (user mode) or
 * <ntddk.h> (kernel mode) first.
 */

#ifndef OVPNSPLIT_IOCTL_H
#define OVPNSPLIT_IOCTL_H

#define OVPNSPLIT_USER_DEVICE_NAME L"\\\\.\\OvpnSplit"

#define OVPNSPLIT_VERSION 1

/* Set (or replace) the configuration. Input: OVPNSPLIT_CONFIG + app entries. */
#define OVPNSPLIT_IOCTL_SET_CONFIG CTL_CODE(FILE_DEVICE_NETWORK, 0x800, METHOD_BUFFERED, FILE_WRITE_ACCESS)
/* Remove the configuration: no process is redirected any more. */
#define OVPNSPLIT_IOCTL_CLEAR      CTL_CODE(FILE_DEVICE_NETWORK, 0x801, METHOD_BUFFERED, FILE_WRITE_ACCESS)

#define OVPNSPLIT_FLAG_HAS_V4 0x1
#define OVPNSPLIT_FLAG_HAS_V6 0x2

#define OVPNSPLIT_MAX_APPS        256
#define OVPNSPLIT_MAX_APPID_BYTES 1024

#pragma pack(push, 1)

/*
 * Followed in the buffer by app_count entries, each:
 *   USHORT size;        number of bytes in data
 *   UCHAR  data[size];  WFP app id of a *selected* application, exactly the
 *                       bytes returned by FwpmGetAppIdFromFileName0()
 *
 * Every process whose app id is NOT in the list has its (wildcard) socket
 * bind redirected to phys_v4 / phys_v6, i.e. it leaves through the physical
 * adapter instead of the VPN.  Processes in the list are left alone and use
 * the normal routing table (the VPN default route).
 */
typedef struct _OVPNSPLIT_CONFIG
{
    ULONG version;
    ULONG flags;
    UCHAR phys_v4[4];
    UCHAR phys_v6[16];
    ULONG app_count;
} OVPNSPLIT_CONFIG;

#pragma pack(pop)

#endif /* OVPNSPLIT_IOCTL_H */
