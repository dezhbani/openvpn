/*
 *  OpenVPN per-application split tunneling -- WFP callout driver
 *
 *  This program is free software; you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License version 2
 *  as published by the Free Software Foundation.
 *
 * A WFP callout at the ALE bind-redirect layers (IPv4 and IPv6).  While
 * openvpn.exe has a configuration loaded, every socket bind by a process that
 * is NOT in the selected-application list and that uses a wildcard local
 * address is rewritten to the physical adapter's address.  Windows then
 * routes that socket out of the physical adapter even though the VPN holds
 * the default route.  Selected applications are not touched and therefore use
 * the VPN.
 *
 * The configuration is bound to the handle that set it: when openvpn.exe
 * closes the handle or dies, redirection stops (fail-open to "everything via
 * VPN", the normal redirect-gateway behaviour).
 *
 * NOTE: this file has not been compiled or tested in this repository; it
 * needs the Windows Driver Kit and a signed build.  See README.txt.
 */

#include <ntddk.h>
#include <wdmsec.h>
#include <ndis.h>
#include <fwpsk.h>
/* initguid.h must come before fwpmk.h so that the FWPM_LAYER_* GUIDs used below
 * (e.g. FWPM_LAYER_ALE_BIND_REDIRECT_V4) are defined here and not left unresolved */
#include <initguid.h>
#include <fwpmk.h>

#include "ovpnsplit_ioctl.h"

#define OVPNSPLIT_TAG 'tpSO'

/* {8b0e7c1a-3f5d-4a2e-9c61-5d2a7b9e4f01} */
DEFINE_GUID(OVPNSPLIT_CALLOUT_V4, 0x8b0e7c1a, 0x3f5d, 0x4a2e, 0x9c, 0x61, 0x5d, 0x2a, 0x7b, 0x9e, 0x4f, 0x01);
/* {8b0e7c1a-3f5d-4a2e-9c61-5d2a7b9e4f02} */
DEFINE_GUID(OVPNSPLIT_CALLOUT_V6, 0x8b0e7c1a, 0x3f5d, 0x4a2e, 0x9c, 0x61, 0x5d, 0x2a, 0x7b, 0x9e, 0x4f, 0x02);
/* {8b0e7c1a-3f5d-4a2e-9c61-5d2a7b9e4f03} */
DEFINE_GUID(OVPNSPLIT_SUBLAYER, 0x8b0e7c1a, 0x3f5d, 0x4a2e, 0x9c, 0x61, 0x5d, 0x2a, 0x7b, 0x9e, 0x4f, 0x03);

typedef struct _APP_ENTRY
{
    LIST_ENTRY link;
    USHORT size; /* bytes in data, without trailing NUL */
    WCHAR data[1];
} APP_ENTRY;

static struct
{
    KSPIN_LOCK lock;
    BOOLEAN active;
    ULONG flags;
    UCHAR v4[4];
    UCHAR v6[16];
    LIST_ENTRY apps;
    PFILE_OBJECT owner;
} g;

static PDEVICE_OBJECT g_device;
static HANDLE g_engine;
static UINT32 g_callout_id_v4, g_callout_id_v6;

/* ------------------------------------------------------------------ */
/* configuration                                                      */
/* ------------------------------------------------------------------ */

static VOID
free_app_list(LIST_ENTRY *head)
{
    while (!IsListEmpty(head))
    {
        LIST_ENTRY *e = RemoveHeadList(head);
        ExFreePoolWithTag(CONTAINING_RECORD(e, APP_ENTRY, link), OVPNSPLIT_TAG);
    }
}

static VOID
clear_config(PFILE_OBJECT only_if_owner)
{
    KIRQL irql;
    LIST_ENTRY old;
    InitializeListHead(&old);

    KeAcquireSpinLock(&g.lock, &irql);
    if (only_if_owner == NULL || g.owner == only_if_owner)
    {
        g.active = FALSE;
        g.owner = NULL;
        g.flags = 0;
        while (!IsListEmpty(&g.apps))
        {
            InsertTailList(&old, RemoveHeadList(&g.apps));
        }
    }
    KeReleaseSpinLock(&g.lock, irql);
    free_app_list(&old);
}

/* the blob data is a NUL-terminated wide string: drop the terminator */
static USHORT
strip_nul(const WCHAR *w, USHORT bytes)
{
    if (bytes >= sizeof(WCHAR) && w[bytes / sizeof(WCHAR) - 1] == L'\0')
    {
        bytes -= sizeof(WCHAR);
    }
    return bytes;
}

static NTSTATUS
set_config(PFILE_OBJECT owner, const UCHAR *buf, ULONG len)
{
    const OVPNSPLIT_CONFIG *cfg;
    const UCHAR *p, *end = buf + len;
    LIST_ENTRY list;
    ULONG i;
    KIRQL irql;
    NTSTATUS status = STATUS_SUCCESS;

    if (len < sizeof(*cfg))
    {
        return STATUS_BUFFER_TOO_SMALL;
    }
    cfg = (const OVPNSPLIT_CONFIG *)buf;
    if (cfg->version != OVPNSPLIT_VERSION || cfg->app_count > OVPNSPLIT_MAX_APPS
        || (cfg->flags & ~(OVPNSPLIT_FLAG_HAS_V4 | OVPNSPLIT_FLAG_HAS_V6)) || cfg->flags == 0)
    {
        return STATUS_INVALID_PARAMETER;
    }

    InitializeListHead(&list);
    p = buf + sizeof(*cfg);
    for (i = 0; i < cfg->app_count; i++)
    {
        USHORT size, eff;
        APP_ENTRY *e;

        if ((SIZE_T)(end - p) < sizeof(USHORT))
        {
            status = STATUS_INVALID_PARAMETER;
            break;
        }
        RtlCopyMemory(&size, p, sizeof(size));
        p += sizeof(USHORT);
        if (size == 0 || (size % sizeof(WCHAR)) || size > OVPNSPLIT_MAX_APPID_BYTES
            || (SIZE_T)(end - p) < size)
        {
            status = STATUS_INVALID_PARAMETER;
            break;
        }
        e = ExAllocatePoolWithTag(NonPagedPoolNx, sizeof(APP_ENTRY) + size, OVPNSPLIT_TAG);
        if (!e)
        {
            status = STATUS_INSUFFICIENT_RESOURCES;
            break;
        }
        RtlCopyMemory(e->data, p, size);
        eff = strip_nul(e->data, size);
        e->size = eff;
        p += size;
        InsertTailList(&list, &e->link);
    }
    if (!NT_SUCCESS(status))
    {
        free_app_list(&list);
        return status;
    }

    KeAcquireSpinLock(&g.lock, &irql);
    if (g.owner != NULL && g.owner != owner)
    {
        status = STATUS_DEVICE_BUSY; /* another openvpn instance owns the driver */
    }
    else
    {
        LIST_ENTRY old;
        InitializeListHead(&old);
        while (!IsListEmpty(&g.apps))
        {
            InsertTailList(&old, RemoveHeadList(&g.apps));
        }
        while (!IsListEmpty(&list))
        {
            InsertTailList(&g.apps, RemoveHeadList(&list));
        }
        RtlCopyMemory(g.v4, cfg->phys_v4, sizeof(g.v4));
        RtlCopyMemory(g.v6, cfg->phys_v6, sizeof(g.v6));
        g.flags = cfg->flags;
        g.owner = owner;
        g.active = TRUE;
        KeReleaseSpinLock(&g.lock, irql);
        free_app_list(&old);
        return STATUS_SUCCESS;
    }
    KeReleaseSpinLock(&g.lock, irql);
    free_app_list(&list);
    return status;
}

/* Returns TRUE if redirection is needed; fills target address. */
static BOOLEAN
needs_redirect(const FWP_BYTE_BLOB *proc, BOOLEAN v6, UCHAR *target)
{
    KIRQL irql;
    BOOLEAN redirect = FALSE;
    LIST_ENTRY *e;
    UNICODE_STRING a;

    a.Buffer = (PWCH)proc->data;
    a.Length = strip_nul(a.Buffer, (USHORT)min(proc->size, 0xFFFE));
    a.MaximumLength = a.Length;

    KeAcquireSpinLock(&g.lock, &irql);
    if (g.active && (g.flags & (v6 ? OVPNSPLIT_FLAG_HAS_V6 : OVPNSPLIT_FLAG_HAS_V4)))
    {
        redirect = TRUE;
        for (e = g.apps.Flink; e != &g.apps; e = e->Flink)
        {
            APP_ENTRY *app = CONTAINING_RECORD(e, APP_ENTRY, link);
            UNICODE_STRING b;
            b.Buffer = app->data;
            b.Length = app->size;
            b.MaximumLength = app->size;
            if (RtlEqualUnicodeString(&a, &b, TRUE))
            {
                redirect = FALSE; /* selected application: stays on the VPN */
                break;
            }
        }
        if (redirect)
        {
            RtlCopyMemory(target, v6 ? g.v6 : g.v4, v6 ? 16 : 4);
        }
    }
    KeReleaseSpinLock(&g.lock, irql);
    return redirect;
}

/* ------------------------------------------------------------------ */
/* callout                                                            */
/* ------------------------------------------------------------------ */

static VOID NTAPI
classify_fn(const FWPS_INCOMING_VALUES0 *in_values, const FWPS_INCOMING_METADATA_VALUES0 *in_meta,
            VOID *layer_data, const VOID *classify_context, const FWPS_FILTER1 *filter,
            UINT64 flow_context, FWPS_CLASSIFY_OUT0 *out)
{
    BOOLEAN v6 = (in_values->layerId == FWPS_LAYER_ALE_BIND_REDIRECT_V6);
    UCHAR target[16];
    UINT64 handle = 0;
    FWPS_BIND_REQUEST0 *req = NULL;
    NTSTATUS status;

    UNREFERENCED_PARAMETER(layer_data);
    UNREFERENCED_PARAMETER(flow_context);

    if (!(out->rights & FWPS_RIGHT_ACTION_WRITE))
    {
        return;
    }
    out->actionType = FWP_ACTION_CONTINUE;

    if (!FWPS_IS_METADATA_FIELD_PRESENT(in_meta, FWPS_METADATA_FIELD_PROCESS_PATH)
        || in_meta->processPath == NULL)
    {
        return;
    }
    if (!needs_redirect(in_meta->processPath, v6, target))
    {
        return;
    }

    status = FwpsAcquireClassifyHandle0((VOID *)classify_context, 0, &handle);
    if (!NT_SUCCESS(status))
    {
        return;
    }
    status = FwpsAcquireWritableLayerDataPointer0(handle, filter->filterId, 0, (PVOID *)&req, out);
    if (NT_SUCCESS(status))
    {
        BOOLEAN wildcard;
        if (v6)
        {
            SOCKADDR_IN6 *a = (SOCKADDR_IN6 *)&req->localAddressAndPort;
            static const UCHAR zero[16] = { 0 };
            wildcard = RtlEqualMemory(&a->sin6_addr, zero, 16);
            if (wildcard)
            {
                RtlCopyMemory(&a->sin6_addr, target, 16);
            }
        }
        else
        {
            SOCKADDR_IN *a = (SOCKADDR_IN *)&req->localAddressAndPort;
            wildcard = (a->sin_addr.S_un.S_addr == 0);
            if (wildcard)
            {
                RtlCopyMemory(&a->sin_addr, target, 4);
            }
        }
        /* Only ever rewrite a wildcard bind: this also prevents a redirect loop,
         * because the rewritten address is no longer a wildcard. */
        FwpsApplyModifiedLayerData0(handle, req, 0);
        if (wildcard)
        {
            out->actionType = FWP_ACTION_PERMIT;
        }
    }
    FwpsReleaseClassifyHandle0(handle);
}

static NTSTATUS NTAPI
notify_fn(FWPS_CALLOUT_NOTIFY_TYPE type, const GUID *filter_key, FWPS_FILTER1 *filter)
{
    UNREFERENCED_PARAMETER(type);
    UNREFERENCED_PARAMETER(filter_key);
    UNREFERENCED_PARAMETER(filter);
    return STATUS_SUCCESS;
}

static NTSTATUS
register_layer(const GUID *callout_key, const GUID *layer_um, UINT32 *id)
{
    FWPS_CALLOUT1 sc = { 0 };
    FWPM_CALLOUT0 mc = { 0 };
    FWPM_FILTER0 f = { 0 };
    NTSTATUS status;

    sc.calloutKey = *callout_key;
    sc.classifyFn = classify_fn;
    sc.notifyFn = notify_fn;
    status = FwpsCalloutRegister1(g_device, &sc, id);
    if (!NT_SUCCESS(status))
    {
        return status;
    }

    mc.calloutKey = *callout_key;
    mc.displayData.name = L"OpenVPN split tunnel callout";
    mc.applicableLayer = *layer_um;
    status = FwpmCalloutAdd0(g_engine, &mc, NULL, NULL);
    if (!NT_SUCCESS(status))
    {
        return status;
    }

    f.displayData.name = L"OpenVPN split tunnel filter";
    f.layerKey = *layer_um;
    f.subLayerKey = OVPNSPLIT_SUBLAYER;
    f.weight.type = FWP_EMPTY;
    f.action.type = FWP_ACTION_CALLOUT_UNKNOWN;
    f.action.calloutKey = *callout_key;
    return FwpmFilterAdd0(g_engine, &f, NULL, NULL);
}

/* ------------------------------------------------------------------ */
/* device                                                             */
/* ------------------------------------------------------------------ */

static NTSTATUS
complete(PIRP irp, NTSTATUS status, ULONG_PTR info)
{
    irp->IoStatus.Status = status;
    irp->IoStatus.Information = info;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return status;
}

static NTSTATUS NTAPI
dispatch_create_close(PDEVICE_OBJECT dev, PIRP irp)
{
    UNREFERENCED_PARAMETER(dev);
    return complete(irp, STATUS_SUCCESS, 0);
}

static NTSTATUS NTAPI
dispatch_cleanup(PDEVICE_OBJECT dev, PIRP irp)
{
    UNREFERENCED_PARAMETER(dev);
    clear_config(IoGetCurrentIrpStackLocation(irp)->FileObject);
    return complete(irp, STATUS_SUCCESS, 0);
}

static NTSTATUS NTAPI
dispatch_ioctl(PDEVICE_OBJECT dev, PIRP irp)
{
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(irp);
    NTSTATUS status;
    UNREFERENCED_PARAMETER(dev);

    switch (sp->Parameters.DeviceIoControl.IoControlCode)
    {
        case OVPNSPLIT_IOCTL_SET_CONFIG:
            status = set_config(sp->FileObject, irp->AssociatedIrp.SystemBuffer,
                                sp->Parameters.DeviceIoControl.InputBufferLength);
            break;

        case OVPNSPLIT_IOCTL_CLEAR:
            clear_config(sp->FileObject);
            status = STATUS_SUCCESS;
            break;

        default:
            status = STATUS_INVALID_DEVICE_REQUEST;
    }
    return complete(irp, status, 0);
}

static VOID NTAPI
driver_unload(PDRIVER_OBJECT drv)
{
    UNICODE_STRING link = RTL_CONSTANT_STRING(L"\\DosDevices\\OvpnSplit");
    UNREFERENCED_PARAMETER(drv);

    if (g_engine)
    {
        FwpmEngineClose0(g_engine); /* dynamic session: removes callouts and filters */
    }
    if (g_callout_id_v4)
    {
        FwpsCalloutUnregisterById0(g_callout_id_v4);
    }
    if (g_callout_id_v6)
    {
        FwpsCalloutUnregisterById0(g_callout_id_v6);
    }
    clear_config(NULL);
    IoDeleteSymbolicLink(&link);
    if (g_device)
    {
        IoDeleteDevice(g_device);
    }
}

NTSTATUS
DriverEntry(PDRIVER_OBJECT drv, PUNICODE_STRING reg)
{
    UNICODE_STRING name = RTL_CONSTANT_STRING(L"\\Device\\OvpnSplit");
    UNICODE_STRING link = RTL_CONSTANT_STRING(L"\\DosDevices\\OvpnSplit");
    FWPM_SESSION0 session = { 0 };
    FWPM_SUBLAYER0 sub = { 0 };
    NTSTATUS status;
    BOOLEAN tx = FALSE;

    UNREFERENCED_PARAMETER(reg);
    ExInitializeDriverRuntime(DrvRtPoolNxOptIn);

    KeInitializeSpinLock(&g.lock);
    InitializeListHead(&g.apps);

    drv->DriverUnload = driver_unload;
    drv->MajorFunction[IRP_MJ_CREATE] = dispatch_create_close;
    drv->MajorFunction[IRP_MJ_CLOSE] = dispatch_create_close;
    drv->MajorFunction[IRP_MJ_CLEANUP] = dispatch_cleanup;
    drv->MajorFunction[IRP_MJ_DEVICE_CONTROL] = dispatch_ioctl;

    /* SYSTEM and Administrators only */
    status = IoCreateDeviceSecure(drv, 0, &name, FILE_DEVICE_NETWORK, FILE_DEVICE_SECURE_OPEN,
                                  FALSE, &SDDL_DEVOBJ_SYS_ALL_ADM_ALL, NULL, &g_device);
    if (!NT_SUCCESS(status))
    {
        return status;
    }
    status = IoCreateSymbolicLink(&link, &name);
    if (!NT_SUCCESS(status))
    {
        goto fail;
    }

    session.flags = FWPM_SESSION_FLAG_DYNAMIC;
    status = FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, &session, &g_engine);
    if (!NT_SUCCESS(status))
    {
        goto fail;
    }
    status = FwpmTransactionBegin0(g_engine, 0);
    if (!NT_SUCCESS(status))
    {
        goto fail;
    }
    tx = TRUE;

    sub.subLayerKey = OVPNSPLIT_SUBLAYER;
    sub.displayData.name = L"OpenVPN split tunnel";
    sub.weight = 0x100;
    status = FwpmSubLayerAdd0(g_engine, &sub, NULL);
    if (!NT_SUCCESS(status))
    {
        goto fail;
    }
    status = register_layer(&OVPNSPLIT_CALLOUT_V4, &FWPM_LAYER_ALE_BIND_REDIRECT_V4,
                            &g_callout_id_v4);
    if (!NT_SUCCESS(status))
    {
        goto fail;
    }
    status = register_layer(&OVPNSPLIT_CALLOUT_V6, &FWPM_LAYER_ALE_BIND_REDIRECT_V6,
                            &g_callout_id_v6);
    if (!NT_SUCCESS(status))
    {
        goto fail;
    }
    status = FwpmTransactionCommit0(g_engine);
    if (!NT_SUCCESS(status))
    {
        goto fail;
    }
    g_device->Flags &= ~DO_DEVICE_INITIALIZING;
    return STATUS_SUCCESS;

fail:
    if (tx)
    {
        FwpmTransactionAbort0(g_engine);
    }
    driver_unload(drv);
    g_device = NULL;
    return status;
}
