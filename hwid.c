#include <ntddk.h>
#include <ntddstor.h>
#include <ntstrsafe.h>
#include <intrin.h>

// Объявляем функции, которые компилятор не видит по умолчанию
extern POBJECT_TYPE* IoDriverObjectType;
NTSTATUS ObReferenceObjectByName(
    PUNICODE_STRING ObjectName,
    ULONG Attributes,
    PACCESS_STATE AccessState,
    ACCESS_MASK DesiredAccess,
    POBJECT_TYPE ObjectType,
    KPROCESSOR_MODE AccessMode,
    PVOID ParseContext,
    PVOID* Object
);

static PDEVICE_OBJECT g_devObj = NULL;

static void RandBuf(BYTE* out, size_t len) {
    LARGE_INTEGER t; KeQuerySystemTime(&t);
    srand((unsigned)(t.QuadPart ^ __rdtsc() ^ (ULONG_PTR)out));
    for (size_t i = 0; i < len; i++) out[i] = (BYTE)(rand() & 0xFF);
}

static void RandHexStr(char* out, size_t len) {
    LARGE_INTEGER t; KeQuerySystemTime(&t);
    srand((unsigned)(t.QuadPart ^ __rdtsc()));
    const char* hx = "0123456789ABCDEF";
    for (size_t i = 0; i < len; i++) out[i] = hx[rand() % 16];
    out[len] = 0;
}

static void PatchSmbiosStruct(UCHAR* s, ULONG avail) {
    ULONG off = 0;
    while (off + 4 < avail) {
        UCHAR type = s[off];
        UCHAR length = s[off + 1];
        if (length < 4) break;
        if (type == 1 && length >= 0x19) {
            RandBuf(s + off + 0x08, 16);
        } else if (type == 2 && length >= 0x08) {
            s[off + 0x07] = 0;
        } else if (type == 0 && length >= 0x08) {
            s[off + 0x05] = 0;
        }
        off += length;
        while (off + 1 < avail && (s[off] != 0 || s[off + 1] != 0)) off++;
        off += 2;
    }
}

static void PatchSmbiosPhysical() {
    UINT64 ranges[][2] = {
        {0xE0000, 0x100000},
        {0x7F000000ULL, 0x80000000ULL}
    };
    for (int r = 0; r < 2; r++) {
        for (UINT64 addr = ranges[r][0]; addr < ranges[r][1]; addr += 0x1000) {
            PHYSICAL_ADDRESS pa; pa.QuadPart = addr;
            PUCHAR mapped = (PUCHAR)MmMapIoSpace(pa, 0x1000, MmNonCached);
            if (!mapped) continue;
            if (memcmp(mapped, "_SM_", 4) == 0 || memcmp(mapped, "_SM3_", 5) == 0) {
                PatchSmbiosStruct(mapped + 0x20, 0x1000 - 0x20);
            }
            MmUnmapIoSpace(mapped, 0x1000);
        }
    }
}

typedef NTSTATUS (*PDRIVER_DISPATCH_FCN)(PDEVICE_OBJECT, PIRP);
static PDRIVER_DISPATCH_FCN OrigDiskDispatch = NULL;
static PDRIVER_OBJECT g_diskDrvObj = NULL;

static NTSTATUS HookDiskDispatch(PDEVICE_OBJECT devObj, PIRP irp) {
    NTSTATUS st = OrigDiskDispatch(devObj, irp);
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(irp);
    if (stack->MajorFunction == IRP_MJ_DEVICE_CONTROL &&
        stack->Parameters.DeviceIoControl.IoControlCode == 0x2D1400) {
        if (NT_SUCCESS(st) && irp->AssociatedIrp.SystemBuffer) {
            PSTORAGE_DEVICE_DESCRIPTOR d = (PSTORAGE_DEVICE_DESCRIPTOR)irp->AssociatedIrp.SystemBuffer;
            if (d->SerialNumberOffset && d->SerialNumberOffset < stack->Parameters.DeviceIoControl.OutputBufferLength) {
                PUCHAR sn = (PUCHAR)d + d->SerialNumberOffset;
                char rnd[24];
                RandHexStr(rnd, 20);
                RtlCopyMemory(sn, rnd, 20);
            }
        }
    }
    return st;
}

static void HookDisk() {
    UNICODE_STRING name;
    RtlInitUnicodeString(&name, L"\\Driver\\disk");
    if (!NT_SUCCESS(ObReferenceObjectByName(&name, OBJ_CASE_INSENSITIVE, NULL, 0,
        *IoDriverObjectType, KernelMode, NULL, (PVOID*)&g_diskDrvObj))) return;
    OrigDiskDispatch = g_diskDrvObj->MajorFunction[IRP_MJ_DEVICE_CONTROL];
    ULONG cr0 = __readcr0();
    __writecr0(cr0 & ~0x10000);
    g_diskDrvObj->MajorFunction[IRP_MJ_DEVICE_CONTROL] = HookDiskDispatch;
    __writecr0(cr0);
}

#define IOCTL_SPOOF_ALL CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS)

static NTSTATUS DispatchCreate(PDEVICE_OBJECT d, PIRP irp) {
    irp->IoStatus.Status = STATUS_SUCCESS;
    irp->IoStatus.Information = 0;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

static NTSTATUS DispatchIoctl(PDEVICE_OBJECT d, PIRP irp) {
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(irp);
    NTSTATUS st = STATUS_SUCCESS;
    if (stack->Parameters.DeviceIoControl.IoControlCode == IOCTL_SPOOF_ALL) {
        PatchSmbiosPhysical();
    } else {
        st = STATUS_INVALID_DEVICE_REQUEST;
    }
    irp->IoStatus.Status = st;
    irp->IoStatus.Information = 0;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return st;
}

NTSTATUS DriverEntry(PDRIVER_OBJECT drv, PUNICODE_STRING reg) {
    UNICODE_STRING devName, symName;
    RtlInitUnicodeString(&devName, L"\\Device\\HwidSpoof");
    RtlInitUnicodeString(&symName, L"\\DosDevices\\HwidSpoof");
    NTSTATUS st = IoCreateDevice(drv, 0, &devName, FILE_DEVICE_UNKNOWN, 0, FALSE, &g_devObj);
    if (!NT_SUCCESS(st)) return st;
    IoCreateSymbolicLink(&symName, &devName);
    drv->MajorFunction[IRP_MJ_CREATE] = DispatchCreate;
    drv->MajorFunction[IRP_MJ_CLOSE]  = DispatchCreate;
    drv->MajorFunction[IRP_MJ_DEVICE_CONTROL] = DispatchIoctl;
    drv->DriverUnload = NULL;
    HookDisk();
    PatchSmbiosPhysical();
    return STATUS_SUCCESS;
}
