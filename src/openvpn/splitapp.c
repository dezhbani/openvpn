/*
 *  OpenVPN -- An application to securely tunnel IP networks
 *             over a single TCP/UDP port, with support for SSL/TLS-based
 *             session authentication and key exchange,
 *             packet encryption, packet authentication, and
 *             packet compression.
 *
 *  This program is free software; you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License version 2
 *  as published by the Free Software Foundation.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License along
 *  with this program; if not, see <https://www.gnu.org/licenses/>.
 */

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "syshead.h"

#ifdef _WIN32

#include <winsock2.h>
#include <ws2ipdef.h>
#include <iphlpapi.h>
#include <winioctl.h>
#include <fwpmu.h>

#include "error.h"
#include "buffer.h"
#include "win32-util.h"
#include "splitapp.h"
#include "../ovpnsplit/ovpnsplit_ioctl.h"

#include "memdbg.h"

static HANDLE g_dev = INVALID_HANDLE_VALUE;

/*
 * Pick the adapter the redirected processes should leave through: up, not the
 * VPN adapter, not loopback/tunnel, has an IPv4 default gateway.  Lowest IPv4
 * metric wins.  Fills the first usable IPv4 / global IPv6 unicast address.
 */
static bool
find_physical_adapter(unsigned long vpn_index, OVPNSPLIT_CONFIG *cfg, struct gc_arena *gc)
{
    ULONG size = 16 * 1024;
    IP_ADAPTER_ADDRESSES *list = NULL, *a, *best = NULL;
    ULONG rc;
    int tries;

    for (tries = 0; tries < 3; tries++)
    {
        list = gc_malloc(size, false, gc);
        rc = GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_INCLUDE_GATEWAYS, NULL, list, &size);
        if (rc != ERROR_BUFFER_OVERFLOW)
        {
            break;
        }
    }
    if (rc != NO_ERROR)
    {
        msg(M_WARN, "SPLITAPP: GetAdaptersAddresses failed: %s", strerror_win32(rc, gc));
        return false;
    }

    for (a = list; a; a = a->Next)
    {
        if (a->OperStatus != IfOperStatusUp || a->IfIndex == vpn_index
            || a->IfType == IF_TYPE_SOFTWARE_LOOPBACK || a->IfType == IF_TYPE_TUNNEL
            || !a->FirstGatewayAddress)
        {
            continue;
        }
        bool has_v4_gw = false;
        for (IP_ADAPTER_GATEWAY_ADDRESS_LH *gw = a->FirstGatewayAddress; gw; gw = gw->Next)
        {
            if (gw->Address.lpSockaddr && gw->Address.lpSockaddr->sa_family == AF_INET)
            {
                has_v4_gw = true;
            }
        }
        if (has_v4_gw && (!best || a->Ipv4Metric < best->Ipv4Metric))
        {
            best = a;
        }
    }
    if (!best)
    {
        msg(M_WARN, "SPLITAPP: no physical adapter with a default gateway found");
        return false;
    }

    for (IP_ADAPTER_UNICAST_ADDRESS *u = best->FirstUnicastAddress; u; u = u->Next)
    {
        const SOCKADDR *sa = u->Address.lpSockaddr;
        if (!sa)
        {
            continue;
        }
        if (sa->sa_family == AF_INET && !(cfg->flags & OVPNSPLIT_FLAG_HAS_V4))
        {
            const BYTE *b = (const BYTE *)&((const SOCKADDR_IN *)sa)->sin_addr;
            if (!(b[0] == 169 && b[1] == 254)) /* skip link-local */
            {
                memcpy(cfg->phys_v4, b, 4);
                cfg->flags |= OVPNSPLIT_FLAG_HAS_V4;
            }
        }
        else if (sa->sa_family == AF_INET6 && !(cfg->flags & OVPNSPLIT_FLAG_HAS_V6))
        {
            const IN6_ADDR *ip6 = &((const SOCKADDR_IN6 *)sa)->sin6_addr;
            if (!IN6_IS_ADDR_LINKLOCAL(ip6) && !IN6_IS_ADDR_LOOPBACK(ip6))
            {
                memcpy(cfg->phys_v6, ip6, 16);
                cfg->flags |= OVPNSPLIT_FLAG_HAS_V6;
            }
        }
    }
    if (!cfg->flags)
    {
        msg(M_WARN, "SPLITAPP: physical adapter has no usable IP address");
        return false;
    }
    return true;
}

bool
splitapp_enable(const char *const *apps, int n, unsigned long vpn_index)
{
    struct gc_arena gc = gc_new();
    FWP_BYTE_BLOB *blobs[OVPNSPLIT_MAX_APPS] = { 0 };
    OVPNSPLIT_CONFIG *cfg = NULL;
    size_t total = sizeof(OVPNSPLIT_CONFIG);
    bool ok = false;
    int i, nblobs = 0;
    DWORD err, returned;
    uint8_t *p;

    splitapp_disable(); /* idempotent across restarts */

    if (n < 0 || n > OVPNSPLIT_MAX_APPS)
    {
        msg(M_WARN, "SPLITAPP: too many applications (max %d)", OVPNSPLIT_MAX_APPS);
        goto out;
    }

    for (i = 0; i < n; i++)
    {
        WCHAR *wpath = wide_string(apps[i], &gc);
        err = wpath ? FwpmGetAppIdFromFileName0(wpath, &blobs[nblobs]) : ERROR_OUTOFMEMORY;
        if (err != ERROR_SUCCESS)
        {
            msg(M_WARN, "SPLITAPP: cannot resolve application '%s': %s", apps[i],
                strerror_win32(err, &gc));
            goto out;
        }
        if (blobs[nblobs]->size == 0 || blobs[nblobs]->size > OVPNSPLIT_MAX_APPID_BYTES)
        {
            msg(M_WARN, "SPLITAPP: application path too long: '%s'", apps[i]);
            nblobs++;
            goto out;
        }
        total += sizeof(USHORT) + blobs[nblobs]->size;
        nblobs++;
    }

    cfg = gc_malloc(total, true, &gc);
    cfg->version = OVPNSPLIT_VERSION;
    cfg->app_count = (ULONG)nblobs;
    if (!find_physical_adapter(vpn_index, cfg, &gc))
    {
        goto out;
    }

    p = (uint8_t *)(cfg + 1);
    for (i = 0; i < nblobs; i++)
    {
        USHORT sz = (USHORT)blobs[i]->size;
        memcpy(p, &sz, sizeof(sz));
        p += sizeof(sz);
        memcpy(p, blobs[i]->data, sz);
        p += sz;
    }

    g_dev = CreateFileW(OVPNSPLIT_USER_DEVICE_NAME, GENERIC_READ | GENERIC_WRITE, 0, NULL,
                        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (g_dev == INVALID_HANDLE_VALUE)
    {
        msg(M_WARN,
            "SPLITAPP: cannot open the ovpnsplit driver (installed? running as administrator?): %s",
            strerror_win32(GetLastError(), &gc));
        goto out;
    }
    if (!DeviceIoControl(g_dev, OVPNSPLIT_IOCTL_SET_CONFIG, cfg, (DWORD)total, NULL, 0, &returned,
                         NULL))
    {
        msg(M_WARN, "SPLITAPP: driver rejected the configuration: %s",
            strerror_win32(GetLastError(), &gc));
        CloseHandle(g_dev);
        g_dev = INVALID_HANDLE_VALUE;
        goto out;
    }

    msg(M_INFO, "SPLITAPP: only %d application(s) use the VPN, all other traffic bypasses it", nblobs);
    ok = true;

out:
    for (i = 0; i < nblobs; i++)
    {
        if (blobs[i])
        {
            FwpmFreeMemory0((void **)&blobs[i]);
        }
    }
    gc_free(&gc);
    return ok;
}

void
splitapp_disable(void)
{
    if (g_dev != INVALID_HANDLE_VALUE)
    {
        DWORD returned;
        DeviceIoControl(g_dev, OVPNSPLIT_IOCTL_CLEAR, NULL, 0, NULL, 0, &returned, NULL);
        CloseHandle(g_dev);
        g_dev = INVALID_HANDLE_VALUE;
    }
}

#endif /* _WIN32 */
