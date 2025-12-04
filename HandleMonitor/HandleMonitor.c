#include <stdio.h>
#include <windows.h>
#include "utils.h"

typedef NTSTATUS(NTAPI* pNtQuerySystemInformation)(
    IN SYSTEM_INFORMATION_CLASS SystemInformationClass,
    OUT PVOID                   SystemInformation,
    IN ULONG                    SystemInformationLength,
    OUT PULONG                  ReturnLength OPTIONAL
);

LPCWSTR GetObjectTypeName(UCHAR ObjectTypeIndex) {
    switch (ObjectTypeIndex) {
    case 1: return L"Type";
    case 2: return L"Directory";
    case 3: return L"SymbolicLink";
    case 4: return L"Token";
    case 5: return L"Process";
    case 6: return L"Thread";
    case 7: return L"Job";
    case 8: return L"DebugObject";
    case 9: return L"Event";
    case 10: return L"EventPair";
    case 11: return L"Mutant";
    case 12: return L"Callback";
    case 13: return L"Semaphore";
    case 14: return L"Timer";
    case 15: return L"Profile";
    case 16: return L"KeyedEvent";
    case 17: return L"WindowStation";
    case 18: return L"Desktop";
    case 19: return L"Composition";
    case 20: return L"RawInputManager";
    case 28: return L"File";
    case 33: return L"Section";
    case 34: return L"Session";
    case 35: return L"Key";
    case 36: return L"ALPC Port";
    default: return L"Unknown";
    }
}

int main() {
    HMODULE hNtDll = GetModuleHandleW(L"ntdll.dll");
    if (!hNtDll) {
        wprintf(L"[-] GetModuleHandleW failed. Error: %lu\n", GetLastError());
        return EXIT_FAILURE;
    }

    pNtQuerySystemInformation NtQuerySystemInformation = (pNtQuerySystemInformation)GetProcAddress(hNtDll, "NtQuerySystemInformation");
    if (!NtQuerySystemInformation) {
        wprintf(L"[-] failed to get NtQuerySystemInformation address\n");
        return EXIT_FAILURE;
    }

    wprintf(L"Input PID: ");
    DWORD PID = 0;
    scanf_s("%d", &PID);
    DWORD foundHandles = 0;
    /**
    * 0xC0000004 : STATUS_INFO_LENGTH_MISMATCH
    * https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-erref/596a1078-e883-4972-9bbc-49e60bebca55
    */
    ULONG bufferSize = 0;
    NTSTATUS ntStatus;
    ntStatus = NtQuerySystemInformation(SystemHandleInformation, NULL, 0, &bufferSize);
    if (ntStatus != 0xC0000004) {
        wprintf(L"[-] NtQuerySystemInformation failed. Error: 0x%X\n", ntStatus);
        return EXIT_FAILURE;
    }

    PSYSTEM_HANDLE_INFORMATION handleInfo = NULL;
    for (int i = 0; i < 10; i++) {
        if (handleInfo) {
            free(handleInfo);
            handleInfo = NULL;
        }

        bufferSize += 1024 * 1024;
        handleInfo = (PSYSTEM_HANDLE_INFORMATION)malloc(bufferSize);
        if (!handleInfo) {
            wprintf(L"[-] Memory allocation failed. Error: %lu\n", GetLastError());
            return EXIT_FAILURE;
        }

        /**
        * 0x00000000 : STATUS_SUCCESS
        * 0xC0000004 : STATUS_INFO_LENGTH_MISMATCH
        * https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-erref/596a1078-e883-4972-9bbc-49e60bebca55
        */
        ntStatus = NtQuerySystemInformation(SystemHandleInformation, handleInfo, bufferSize, &bufferSize);
        if (ntStatus == 0x00000000) {
            wprintf(L"[+] successfully retrieved handle info!. Current size: %d\n", bufferSize);
            break;
        }
        else if (ntStatus == 0xC0000004) {
            wprintf(L"[!] buffer too small. Increasing...\n");
            continue;
        }
        else {
            wprintf(L"[-] NtQuerySystemInformation failed. Error: 0x%X\n", ntStatus);
            free(handleInfo);
            return EXIT_FAILURE;
        }
    }

    HANDLE hProcess = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, PID);
    if (!hProcess) {
        printf("[-] failed to open process. Error: %lu\n", GetLastError());
        printf("[-] process may not exist or access denied.\n");
        goto CLEANUP;
    }
    else {
        wprintf(L"[+] process found!\n");
    }
    CloseHandle(hProcess);

    wprintf(L"\n=== Handle Monitor for PID: %lu ===\n", PID);
    wprintf(L"Total handles in system: %lu\n", handleInfo->NumberOfHandles);
    wprintf(L"\n%-13s %-8s %-20s %-12s %-10s\n",
        L"Handle", L"Type", L"Object Type", L"Access", L"PID");
    wprintf(L"------------------------------------------------------------\n");

    for (DWORD i = 0; i < handleInfo->NumberOfHandles; i++) {
        if (handleInfo->Handles[i].UniqueProcessId == PID) {
            wprintf(L"0x%08X    %-8u %-20s 0x%08X   %-10u\n",
                handleInfo->Handles[i].HandleValue,
                handleInfo->Handles[i].ObjectTypeIndex,
                GetObjectTypeName(handleInfo->Handles[i].ObjectTypeIndex),
                handleInfo->Handles[i].GrantedAccess,
                handleInfo->Handles[i].UniqueProcessId
            );
            foundHandles++;
        }
    }

    printf("Handles: %d\n", foundHandles);

    if (foundHandles == 0) {
        wprintf(L"\n[-] failed.\n");
        goto CLEANUP;
    }

    wprintf(L"\n[+] success!\n");

CLEANUP:
    if (handleInfo) {
        free(handleInfo);
    }
    if (hNtDll) {
        CloseHandle(hNtDll);
    }

    return EXIT_SUCCESS;
}