// get the md5 checksum of a file
// references:
// https://learn.microsoft.com/en-us/windows/win32/seccng/creating-a-hash-with-cng
// https://learn.microsoft.com/en-us/windows/win32/api/bcrypt/nf-bcrypt-bcryptopenalgorithmprovider
// https://learn.microsoft.com/en-us/windows/win32/SecCNG/cng-algorithm-identifiers
// https://learn.microsoft.com/en-us/windows/win32/api/bcrypt/nf-bcrypt-bcryptgetproperty

#include <stdio.h>

#include <windows.h>
#include <ntstatus.h>
#include <ntdef.h>
#include <bcrypt.h>

#pragma comment(lib, "bcrypt.lib")

void PrintHex(const BYTE* data, DWORD len) {
    for ( DWORD i = 0; i < len; i++ )
        printf("%02x", data[i]);
    printf("\n");
}

BOOL HashFileMD5(LPCSTR filePath, PBYTE* hash, DWORD* hashLen) {
    NTSTATUS            status      = STATUS_SUCCESS;
    BCRYPT_ALG_HANDLE   hAlgorithm  = NULL;
    BCRYPT_HASH_HANDLE  hHash       = NULL;
    DWORD               cbHashObj   = 0;
    DWORD               cbHash      = 0;
    DWORD               cbData      = 0;
    PBYTE               pbHashObj   = NULL;
    PBYTE               pbHash      = NULL;
    
    *hash = NULL;
    *hashLen = 0;

    // open algorithm provider for MD5
    status = BCryptOpenAlgorithmProvider( &hAlgorithm, BCRYPT_MD5_ALGORITHM, NULL, 0 );
    if ( ! NT_SUCCESS( status ) ) {
        printf("[-] BCryptOpenAlgorithmProvider -> %d", GetLastError());
        return FALSE;
    }

    // get size of object
    status = BCryptGetProperty( hAlgorithm, BCRYPT_OBJECT_LENGTH, ( PUCHAR )&cbHashObj, sizeof( DWORD ), &cbData, 0 );
    if ( ! NT_SUCCESS( status ) ) {
        printf("[-] BCryptGetProperty Object -> %d", GetLastError());
        BCryptCloseAlgorithmProvider(hAlgorithm, 0);
        return FALSE;
    }

    // get size of hash
    status = BCryptGetProperty( hAlgorithm, BCRYPT_HASH_LENGTH, ( PUCHAR )&cbHash, sizeof( DWORD ), &cbData, 0 );
    if ( ! NT_SUCCESS( status ) ) {
        printf("[-] BCryptGetProperty Hash -> %d", GetLastError());
        BCryptCloseAlgorithmProvider(hAlgorithm, 0);
        return FALSE;
    }

    // allocate memory
    pbHashObj = ( PBYTE )HeapAlloc( GetProcessHeap(), 0, cbHashObj );
    if ( ! pbHashObj ) {
        printf("[-] HeapAlloc Hash Object -> %d", GetLastError());
        BCryptCloseAlgorithmProvider(hAlgorithm, 0);
        return FALSE;
    }

    *hash = ( PBYTE )HeapAlloc( GetProcessHeap(), 0, cbHash );
    if ( ! *hash ) {
        printf("[-] HeapAlloc Hash -> %d", GetLastError());
        HeapFree( GetProcessHeap(), 0, pbHashObj );
        BCryptCloseAlgorithmProvider(hAlgorithm, 0);
        return FALSE;
    }

    // create hash
    status = BCryptCreateHash( hAlgorithm, &hHash, pbHashObj, cbHashObj, NULL, 0, 0 );
    if ( ! NT_SUCCESS( status ) ) {
        printf("[-] BCryptGetProperty Hash -> %d", GetLastError());
        HeapFree( GetProcessHeap(), 0, pbHashObj );
        HeapFree( GetProcessHeap(), 0, *hash );
        BCryptCloseAlgorithmProvider(hAlgorithm, 0);
        return FALSE;
    }

    // open file
    HANDLE  hFile = NULL;
    BYTE    buffer[4096];
    DWORD   bytesRead;

    hFile = CreateFileA( filePath, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL );
    if ( hFile == INVALID_HANDLE_VALUE ) {
        printf("[-] CreateFileA -> %d", GetLastError());
        HeapFree( GetProcessHeap(), 0, pbHashObj );
        HeapFree( GetProcessHeap(), 0, *hash );
        BCryptDestroyHash( hHash );
        BCryptCloseAlgorithmProvider(hAlgorithm, 0);
        return FALSE;
    }

    // hash file in chunks
    while ( ReadFile( hFile, buffer, 4096, &bytesRead, NULL ) && bytesRead > 0 ) {
        status = BCryptHashData( hHash, buffer, bytesRead, 0 );
        if ( ! NT_SUCCESS( status ) ) {
            printf("[-] BCryptHashData -> %d", GetLastError());
            CloseHandle( hFile );
            HeapFree( GetProcessHeap(), 0, pbHashObj );
            HeapFree( GetProcessHeap(), 0, *hash );
            BCryptDestroyHash( hHash );
            BCryptCloseAlgorithmProvider(hAlgorithm, 0);
            return FALSE;
        }
    }

    // finish hash
    status = BCryptFinishHash( hHash, *hash, cbHash, 0 );
    if ( ! NT_SUCCESS( status ) ) {
        printf("[-] BCryptFinishHash -> %d", GetLastError());
        CloseHandle( hFile );
        HeapFree( GetProcessHeap(), 0, pbHashObj );
        HeapFree( GetProcessHeap(), 0, *hash );
        BCryptDestroyHash( hHash );
        BCryptCloseAlgorithmProvider(hAlgorithm, 0);
        return FALSE;
    }

    *hashLen = cbHash;

    // cleanup
    CloseHandle( hFile );
    HeapFree( GetProcessHeap(), 0, pbHashObj );
    BCryptDestroyHash( hHash );
    BCryptCloseAlgorithmProvider(hAlgorithm, 0);

    return TRUE;
}

int main(int argc, char* argv[]) {
    if (argc != 2) {
        printf("Usage: %s <path/to/file>", argv[0]);
        return 1;
    }

    BYTE *hash = NULL;
    DWORD hashLen = 0;

    if ( ! HashFileMD5( argv[1], &hash, &hashLen ) ) {
        printf("[-] Failed to get hash of file :(");
        return 1;
    }

    printf("[+] md5sum: ");
    PrintHex(hash, hashLen);
    HeapFree( GetProcessHeap(), 0, hash );

    return 0;
}