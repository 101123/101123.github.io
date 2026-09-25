---
title: "An analysis of Easy Anti-Cheat's handshake and how a decade old vulnerability allows for undetectable cheating"
publishDate: 2026-09-25
description: "How a decade old vulnerability undermines an entire anti-cheat."
tags: [ anti-cheat, reverse-engineering, cryptography ]
---

# Introduction

This is not an attack on Easy Anti-Cheat or Epic Games. This analysis is published for educational purposes only.

If you'd like to follow along with the references to builds, they are uploaded on [this repository.](https://github.com/101123/eac-handshake-vulnerability-files)

## Terms

* EAC - Easy Anti-Cheat
* EOS - Epic Online Services
* EAC client - The anti-cheat module loaded into a game protected by Easy Anti-Cheat.
* EAC backend - Easy Anti-Cheat's backend service.
* DHM - Diffie–Hellman; Unless otherwise stated, DHM in this write-up refers to 2048-bit Diffie–Hellman.
* GCM - Galois/Counter Mode — Unless otherwise stated, GCM in this write-up refers to AES-256-GCM.

# The Handshake

The following section contains a message-by-message walkthrough of a real handshake. The raw hex-dumps are included so you can visualize the contents of each message.

## Message Structure

Before looking at the handshake itself, it is useful to understand the headers that make up an EAC message.

```cpp
#pragma pack( push, 1 )

enum MessageFlags {
    StartData = 1,
    EndData = 2,
    Ack = 4,
    ServerSessionRequest = 8,
    ClientSessionGive = 16,
    ServerSessionFinalize = 32,
    ClientSessionFinalize = 64
};

struct MessageHeader {
    uint16_t Version; /* Always 2 */
    uint16_t Flags;
    uint64_t SessionId;
    uint64_t Sequence;
    uint32_t Checksum;
};

struct InternalHeader {
    uint32_t Size;
    uint32_t _; /* Always 1 */
    uint32_t Checksum;
    uint32_t __; /* Always 6 */
    uint32_t ActionId;
    uint32_t Flags;
}

#pragma pack( pop )
```

Every message begins with a 24 byte **MessageHeader**. If a message has some action associated with it, a 24 byte **InternalHeader** comes right after it. Messages are fragmented at the 512 byte boundary.

## Session Establishment

The handshake begins with four messages used to establish the session between the client and server. These messages consist only of the **MessageHeader** structure.

### 1 — Server Request Session (S2C)

```
- Message Header

02 00
0B 00
4B A6 D0 7C 00 00 00 00
00 00 00 00 00 00 00 00
41 DF C0 86
```

### 2 - Client Give Session (C2S)

```
- Message Header

02 00
13 00
4B A6 D0 7C 00 00 00 00
00 4D 6F 62 DB 20 68 84
6E 6F 64 67
```

### 3 — Server Finalize Session (S2C)

```
- Message Header

02 00
23 00
4B A6 D0 7C 00 00 00 00
00 4D 6F 62 DB 20 68 84
6E 01 D8 8E
```

### 4 — Client Finalize Session (C2S)

```
- Message Header

02 00 
47 00 
4B A6 D0 7C 00 00 00 00 
00 00 00 00 00 00 00 00 
E5 09 35 5A
```

The only thing to note here is the ```Flags``` field changing to establish the session, and the ```Sequence``` field being used as a union for the client ```SessionId```.

## Key Exchange

After the session is established, a DHM key exchange takes place between the client and EAC backend. The server requests the client’s DHM public key, which it forwards to the backend.

The backend generates a DHM keypair and the upgraded NetProtect key for the session, then returns its signed DHM public key and the NetProtect key to the server. The server forwards the signed public key to the client.

The client and EAC backend independently derive the same DHM shared secret, hash it with SHA-256, and use the result to initialize their GCM contexts, securing subsequent communication between them.

### 1 — Server Request Client Public Key (S2C, Message ID 10)

```
- Message Header

02 00
03 00
4B A6 D0 7C 00 00 00 00
00 00 00 00 00 00 00 00
C2 2F A6 1A

- Internal Header

18 00 00 00
01 00 00 00
B7 4C AC 05
06 00 00 00
0A 00 00 00
00 00 00 00
```

### 2 — Client Give Public Key (C2S, Message ID 11)

```
- Message Header

02 00
03 00
4B A6 D0 7C 00 00 00 00
00 00 00 00 00 00 00 00
0D DA C4 FA

- Internal Header

5C 01 00 00
01 00 00 00
D0 88 14 A7
06 00 00 00
0B 00 00 00
00 00 00 00

- Payload

    65 00 00 00 05 00 00 00 7C 35 00 00 17 C9 94 00 
    00 00 00 00
    
    - AES-256-CBC IV
    
    6D 4F C2 CC 06 0A 80 90 32 BA F3 4E E4 0B 56 6D
    
    - AES-256-CBC Encrypted Client Public Key
    
    29 18 40 7F E3 EE 73 52 FC 23 32 AC D4 CF F4 F8
    06 14 10 DA 79 DC E8 15 29 40 AB 58 38 AC 16 B2
    D9 13 1C 52 86 5A E2 AB 17 E1 92 D4 07 92 8F 8E
    44 B6 27 41 0E C6 B9 2C 67 FB 9D F3 53 35 69 0D
    33 6E 0C A5 B8 62 EE 94 E1 0C 83 93 3E 69 39 AD
    7F 96 C0 49 DC 7B 60 48 E8 67 C2 F4 32 6E 5F 3E
    00 8A E4 17 01 D1 DF 93 0A D4 00 F1 EC F3 32 B9
    92 B7 78 FE CC E0 51 2D A0 C5 6A 6C DF 79 6F E0
    77 A4 7C 13 2A 00 8D E0 1A 65 80 8A D9 85 BA 6D
    EE B8 5D EE 54 63 13 CF F6 F9 01 0B 5D F8 B1 D7
    38 34 A1 07 CA D7 D1 CD 71 28 21 9C EC 3E 72 41
    E1 51 E6 00 94 2D A1 3C F4 E9 7A B6 74 33 BA 83
    7A C1 19 58 48 7F 55 C8 9A D5 8F 19 12 DD FE 40
    FF 71 B3 BE 4F 98 68 59 22 DE 78 E7 D1 D7 D6 8E
    EB 14 01 2F C6 EA 9A 92 43 FA 15 BA 0F 87 77 C9
    D2 1E 81 89 A6 D3 7D DD 7D 2E 8C 0A E7 26 C7 FC
    
    - HMAC-SHA256
    
    AA 95 12 46 08 87 8A 29 D2 01 A0 DB B7 CA 2D 5E
    49 82 39 1F 41 CA A2 97 08 E3 20 DB 9F 49 70 6C
```

**Client Give Public Key** contains the client's DHM public key encrypted with AES-256-CBC and authenticated with HMAC-SHA256.

Both operations are keyed with a master key, which is a 32-byte key that rotates per build.

The master key can be found in the EAC client by searching for the EAC backend RSA public key modulus and exponent.

```
C95D70E69D3D81B7A836EFE54E757FBFC9EBBC887F129CDAC59C8A9262A976688C0D37A12072DFF317051F70CB23CE6B9107B67A72F5CC765EC7C6C01DD7757488F2D5E95ACFDBB1D65C5F536C48059D30B46ADA35FC9A9F89B5BA1E7CB863D09E8ABD573462B353A69D00E3C381DBD33E0215136F422A11A255D0870929771D
```

![](/assets/eac-handshake-analysis/a.png)

### 3 - Server Give Public Key (S2C, Message ID 12)

```
- Fragment 1

    - Message Header
    
    02 00
    01 00
    4B A6 D0 7C 00 00 00 00
    01 00 00 00 00 00 00 00
    FB 7B E1 D4
    
    - Internal Header
    
    00 02 00 00
    01 00 00 00
    14 5A 22 4B
    06 00 00 00
    0C 00 00 00
    01 00 00 00
    
    - Payload
    
        00 00 00 00 05 6E 4A 1E 87 6F 2F 81 17 CA 67 DF
        9C 95 0C 0A 6A F9 96 B9 F9 D6 72 89 4E FA 56 0B
        1F B0 AC 37 B1 0A DF BB C5 9F D1 40 0D EE 63 CF
        43 4B 88 40 00 00 00 00 00 00 00 00 00 00 00 00
        00 00 00 00
    
        66 00 00 00 05 00 00 00 7C 35 00 00 67 42 B3 A2
        A0 01 00 00
        
        - AES-256-CBC IV
        
        65 D4 87 DE DE 1B A0 35 48 F3 DB CD 47 70 76 6E
        
        - AES-256-CBC Encrypted Server Public Key
        
        05 47 AB 61 F0 96 8C 0F 8B 48 06 CE 31 58 80 CA
        45 12 CD 47 28 3C E5 F0 8F AB E9 E6 01 23 7F 24
        15 CA 27 19 59 5C 9D 82 78 66 F3 20 1C D2 49 E7
        13 5A 63 12 B2 3A 47 6F 45 71 E1 E6 D1 F2 2D 4E
        1B F7 CB A4 B8 DE 41 04 64 3C 63 B1 0F A6 46 0B
        E9 BB 49 A3 D6 B3 8F D6 53 E8 5C 91 08 5D D9 6B
        AC 40 60 5C 39 EA 57 A1 31 FE 60 3C 78 55 B0 50
        56 7D 6B B0 6B 50 C4 FA B8 61 6D 15 A3 DE 59 9A
        95 21 81 4C 39 21 D8 14 DC 10 3C 47 16 B2 70 76
        99 81 B7 73 94 43 0D 34 B6 BD 67 D9 74 25 2F FB
        5A C2 DE 1C 4F 35 43 B3 3B FA 52 26 C5 C1 70 92
        FC 48 71 7E A0 FF F9 A3 30 2C 6E E6 4C 6B D9 E2
        7E A1 CA BF 7E FF A0 E6 CD 8B F8 9D 8E 66 AF 00
        B7 6F 55 18 5F 0F 43 35 77 4D 15 A4 32 6C B6 69
        6D 77 96 12 D4 5D BF C5 67 F2 4A A3 F4 40 3F EF
        2F 5C 00 38 A1 6F 87 3E DD D5 C9 37 04 04 79 AA
        
        - RSA PKCS #1 v1.5 SHA-256 Signature
        
        01 AA 2D 35 06 B2 EC EF 51 19 73 A7 33 A1 78 79
        C2 55 69 F9 55 53 63 4D 8B D9 72 F1 61 FC 48 BC
        9A 0E 1F CA FC 4E F8 18 D7 5E 3C BA 80 6C 46 10
        5C B6 ED 78 99 80 A2 55 6B 55 2C 32 02 F8 3E 51
        41 6F 89 7C EE 1A 51 30 22 59 E1 E6 B6 CC 5A 01
        7D CC 96 AF 9E 21 DB 51 57 24 E4 AC 43 C3 26 5D
        E3 1E 38 08 5B D8 80 C2

- Fragment 2

    - Message Header

    02 00
    02 00
    4B A6 D0 7C 00 00 00 00
    02 00 00 00 00 00 00 00
    84 3C CD 59

    - Payload

        - RSA PKCS #1 v1.5 SHA-256 Signature (cont.)
        
        D8 13 6A 28 26 AB 7B 6C 28 6B E9 80 30 EF 24 F2
        19 2E 87 89 A1 74 81 F8
```

**Server Give Public Key** contains the EAC backend's DHM public key encrypted with AES-256-CBC using the same master key used in **Client Give Public Key**.

Unlike **Client Give Public Key**, the backend's public key response carries an RSA PKCS #1 v1.5 SHA-256 signature. The client verifies this signature using the EAC backend RSA public key before accepting and decrypting the DHM public key, ensuring the response originated from the EAC backend.

## Client Authentication

### 1 - Client Give Authentication (C2S, Message ID 13)

For brevity and because it's not relevant, I'm not going to provide a full explanation of this message, but it contains the following information Base64 encoded along with build information and other metadata.

```
{
  "header": {
    "kid": "",
    "typ": "",
    "alg": ""
  },
  "payload": {
    "clientId": "",
    "productId": "",
    "iss": "",
    "env": "",
    "nonce": "",
    "organizationId": "",
    "features": [
      "AntiCheat",
      "PlayerReports",
      "Sanctions"
    ],
    "productUserId": "",
    "organizationUserId": "",
    "clientIp": "",
    "deploymentId": "",
    "sandboxId": "",
    "tokenType": "",
    "exp": 0,
    "iat": 0,
    "account": {
      "idp": "",
      "displayName": "",
      "id": "",
      "plf": ""
    },
    "jti": ""
  }
}
```

## NetProtect Key

### 1 - Server Give NetProtect Key (S2C, Message ID 15)

```
- Message Header

02 00
03 00
4B A6 D0 7C 00 00 00 00
03 00 00 00 00 00 00 00
EF 08 A2 C6

- Internal Header

CA 01 00 00
01 00 00 00
8B 90 21 B6
06 00 00 00
0F 00 00 00 
03 00 00 00

- Payload

    54 00 00 00 05 6E 4A 1E 87 6F 2F 81 17 CA 67 DF
    9C 95 0C 0A 6A F9 96 B9 F9 D6 72 89 4E FA 56 0B
    1F B0 AC 37 B1 0A DF BB C5 9F D1 40 0D EE 63 CF
    43 4B 88 40
    
    - AES-256-GCM IV
    
    CC 52 0F F5 DE BF FA 18 F1 67 BF 85 E6 19 F4 CD
    
    - AES-256-GCM Encrypted Data
    
    B6 18 83 AA C6 11 43 55 1D C0 83 D7 4C D1 FA E6
    C5 BA 80 F2 5A 1E 19 88 F8 07 BE 06 2B B5 F9 37
    E1 5A 82 AF 7A D8 D6 07 B1 4B 24 9D A9 AC 03 14
    16 5D 39 35 5F 86 55 B2 0B B6 BE 9A BD BF 49 AA
    5D 89 C0 ED C4 6B 17 1C 78 9D 11 61 B1 90 99 80
    77 19 DF E6 31 31 A2 D9 44 A2 CF 3F B3 34 68 C4
    69 74 4A AB D3 33 21 66 C9 9D DC F1 E4 34 1B 22
    B6 3F 00 E3 1C 44 17 EB F1 16 94 A5 86 56 F4 39
    7D 9E DC 06 39 C0 68 12 14 AE 00 E6 D9 06 87 B2
    B6 B9 B9 E6 2B CD 25 1F E4 7F BB CF AD 73 A5 EE
    73 E2 50 79 4A 05 DD 77 BE A1 E8 4C 90 4A FA 43
    2E F0 7B 9D 64 C0 86 D1 AC BF FD DB 8D 68 15 FA
    43 92 38 B6 0F 3A E9 1E 36 26 23 B6 01 F4 56 57
    86 C8 41 78 70 00 40 56 17 94 AF 35 5F 60 08 62
    96 B6 A9 B6 EE ED 06 4E 1C 81 EF 68 FC B0 10 CA
    28 46 76 D1 5F 51 DA 22 2D 02 32 92 06 80 83 D2
    6E 3F 10 7E 86 14 C9 59 81 9F 8C DB 0B 8E A0 F5
    E4 08 8F 82 B5 7C D8 1E F8 A2 63 6B A9 5B 9E 81
    38 82 D7 61 61 C4 94 2C 2E 46 39 58 77 50 9C 5C
    D8 06 70 53 3B C0 83 51 C3 3D 2D 56 74 8B 8D CB
    FD 12 7A 71 1C 5B 72 D3 2A 9E 50 DE E7 16 AF 80
    2B 51 A7 F4 14 2A A5 67 BD 9A C5 98 C5 00
    
    - AES-256-GCM Authentication Tag
    
    B8 F1 B2 CB 53 32 07 30 07 7A 7D E0 AC 92 8C A8
```

After the client authenticates itself, the server sends over the upgraded key used by NetProtect. The payload carried by this message may be 32, 350, and most recently added on **August 14th, 2026**, 382 bytes. The actual NetProtect key is the first 16 bytes of the decrypted payload duplicated to form a 32-byte AES-256-GCM key.

The NetProtect key is special as it's used by [```EOS_AntiCheatClient_ProtectMessage```](https://dev.epicgames.com/docs/api-ref/functions/eos-anti-cheat-client-protect-message) and [```EOS_AntiCheatClient_UnprotectMessage```](https://dev.epicgames.com/docs/api-ref/functions/eos-anti-cheat-server-unprotect-message) to encrypt game traffic.

The only game I'm aware of that uses these API's is Rust by Facepunch Studios. If we take a look at [Devblog 183](https://rust.facepunch.com/news/devblog-183) published on **October 26th, 2017**, we can find a now ironic section on network encryption where they announced their migration to a pre-EOS version of these API's.

![](/assets/eac-handshake-analysis/b.png)

Prior to this update, packet cheats like [RustGlory](https://www.youtube.com/watch?v=0J7kgRY8CjA) sat between the game client and server and parsed game traffic and forged their own messages to create a quite functional cheat.

# The Vulnerability

Now that we've gone over the handshake, you may be asking yourself what the problem is. Secure communication from the EAC client to the backend is established through a Diffie-Hellman key exchange which is a cryptographically sound approach in isolation.

The vulnerability lies in how the EAC client generates the entropy used to seed its DHM keypair.

In order to understand why the vulnerability exists, you should know that the EAC client uses a statically linked [mbedTLS](https://github.com/Mbed-TLS/mbedtls) for its cryptographic needs. The same vulnerable initialization of a ```mbedtls_entropy_context``` can be observed in builds from **January 9th, 2018**, and **September 17th, 2026**.

I am not sure when this vulnerability was introduced as the earliest version I could find on the internet was the **January 9th, 2018** build from [UnKnoWnCheaTs](https://www.unknowncheats.me/forum/downloads.php?do=file&id=22476), but given the nature of this vulnerability, it's likely it was present for many years prior, potentially even since the inception of Easy Anti-Cheat.

```cpp title="January 9th, 2018" {16-24}
__int64 __fastcall sub_3C0340(__int64 a1)
{
  __int64 result; // rax

  result = (__int64)sub_3FD6A4((unsigned __int8 *)a1, a2: 0, a3: 912);
  *(_DWORD *)(a1 + 8) = 1779033703;
  *(_QWORD *)a1 = 0;
  *(_DWORD *)(a1 + 104) = 0;
  *(_DWORD *)(a1 + 12) = 0xBB67AE85;
  *(_DWORD *)(a1 + 16) = 1013904242;
  *(_DWORD *)(a1 + 20) = -1521486534;
  *(_DWORD *)(a1 + 24) = 1359893119;
  *(_DWORD *)(a1 + 28) = -1694144372;
  *(_DWORD *)(a1 + 32) = 528734635;
  *(_DWORD *)(a1 + 36) = 1541459225;
  if ( *(int *)(a1 + 108) < 20 )
  {
    result = 5LL * *(int *)(a1 + 108);
    *(_QWORD *)(a1 + 8 * result + 112) = sub_3C0698;
    *(_QWORD *)(a1 + 8 * result + 120) = 0;
    *(_QWORD *)(a1 + 8 * result + 136) = 4;
    *(_DWORD *)(a1 + 8 * result + 144) = 0;
    ++*(_DWORD *)(a1 + 108);
  }
  return result;
}
```

```cpp title="September 17th, 2026" {21-31}
__int64 __fastcall sub_749B5(__int64 a1, __int64 a2, __int64 a3, __int64 a4)
{
  unsigned __int64 v4; // rdi
  __int64 v5; // rdi
  __int64 v6; // rsi
  __int64 v7; // rdi
  __int64 v8; // rsi
  __int64 result; // rax
  __int64 v10; // rax

  v4 = a4
     ^ (0x9E3779B97F4A7C15LL
      * ((0x9E3779B97F4A7C15LL * a4) ^ ((0x9E3779B97F4A7C15LL * a4) >> 32 >> ((0x9E3779B97F4A7C15LL * a4) >> 60))));
  sub_26D600(a1: v4, a2: a3, a3: 0, a4: a3, a5: (0x7AD1C04CC48F5D41LL * v4) ^ 0xC1604A9986FB1441LL);
  sub_26D600(a1: v5, a2: v6, a3: 0, a4: v6, a5: (0xA9F53236B15898B0LL * v5) ^ 0x10DBA2F8D17A8A0LL);
  *(_OWORD *)(v8 + 16) = xmmword_2C3EB0;
  *(_OWORD *)(v8 + 32) = xmmword_2C3EA0;
  *(_OWORD *)(v8 + 48) = xmmword_2C3E90;
  *(_OWORD *)(v8 + 64) = xmmword_2C3E80;
  *(_DWORD *)(v8 + 208) = 0;
  result = *(int *)(v8 + 216);
  if ( (int)result <= (int)((-316083534 * v7) ^ 0x34A5E8A1) )
  {
    v10 = 5 * result;
    *(_QWORD *)(v8 + 8 * v10 + 224) = sub_21731E;
    *(_QWORD *)(v8 + 8 * v10 + 232) = 0;
    *(_QWORD *)(v8 + 8 * v10 + 248) = (0x8CF305EB89316078LL * v7) ^ 0xA57F970B5A0B487CLL;
    *(_DWORD *)(v8 + 8 * v10 + 256) = 0;
    result = (-488715909 * (_DWORD)v7) ^ 0xB5DB8A7A;
    *(_DWORD *)(v8 + 216) += result;
  }
  return result;
}
```

The relevant code is the highlighted [```mbedtls_entropy_add_source```](https://github.com/Mbed-TLS/mbedtls/blob/e0f13347fd78c63099d5ebd5258702e9ac327e58/library/entropy.c#L174) at the bottom of each function which can be recognized in the **January 9th, 2018** build by the ```MBEDTLS_ENTROPY_MAX_SOURCES``` check which is defined as ```20```.

```mbedtls_entropy_add_source``` registers a user-provided entropy callback through its ```f_source``` parameter. We can see that the entropy callback provided by the EAC client is ```sub_3C0698``` and ```sub_21731E```, respectively.

The entropy callback was further obfuscated in the last few months, but if we take a look at build from earlier this year, we can see what it does -

```cpp
__int64 __fastcall sub_28641(__int64 a1, __int64 a2, __int64 a3, __int64 a4, unsigned __int64 a5, __int64 a6)
{
  _DWORD *v7; // rdi
  _QWORD *v8; // rsi
  int v9; // eax
  _DWORD v11[10]; // [rsp+20h] [rbp-28h] BYREF

  sub_67A43(a1: a3, a2: a6, a3, a4: v11);
  v9 = v11[0];
  *v8 = 0;
  if ( a5 >= 4 )
  {
    *v7 = v9;
    *v8 = 4;
  }
  return 0;
}
```

The callback does not decompile cleanly nor is it obvious what it does as it goes through a dynamically resolved import stub, but it is semantically equivalent to -

```cpp
int eac_entropy_source( void* data, unsigned char* output, size_t len, size_t* olen ) {
    LARGE_INTERGER time;
    RtlQueryPerformanceCounter( &time );

    *olen = 0;

    if ( len >= 4 ) {
        *( unsigned int* )( output ) = time.LowPart;
        *olen = 4;
    }

    return 0;
}
```

The problem is that the entropy callback supplies only the lower 32 bits of ```RtlQueryPerformanceCounter```, and this value is the sole input used to seed a ```mbedtls_ctr_drbg_context``` which is passed into ```mbedtls_dhm_make_public``` to generate the key pair for the EAC client. 

This limits the seed space to 2³², or roughly 4.3 billion possible values, which is small enough to make a precomputed lookup table feasible.

What makes this especially interesting is that if we take a look at mbedTLS's [config.h](https://github.com/Mbed-TLS/mbedtls/blob/e0f13347fd78c63099d5ebd5258702e9ac327e58/include/mbedtls/config.h#L1015), ```MBEDTLS_NO_DEFAULT_ENTROPY_SOURCES``` is left undefined by default, meaning mbedTLS registers its built-in cryptographically secure entropy sources when the entropy context is initialized.

The mbedTLS configuration used by the EAC client instead defines ```MBEDTLS_NO_DEFAULT_ENTROPY_SOURCES```, disabling those default sources and leaving their custom callback as the sole source of entropy.

It's worth noting that this vulnerability is only present on Windows. In the macOS build of EAC, the equivalent function also initializes an ```mbedtls_entropy_context```, but the built-in ```/dev/urandom``` entropy source remains enabled alongside EAC's additional custom callback.

```cpp title="macOS" {10-28}
__int64 __fastcall sub_85CFC(int *a1)
{
  __int64 result; // x0
  __int64 v3; // x8
  int *v4; // x9
  int *v5; // x9

  bzero(a1, a2: 0x400u);
  result = sub_962E4(result: (__int64)a1, a2: 0);
  v3 = a1[54];
  if ( (int)v3 <= 19 )
  {
    v4 = &a1[10 * v3];
    *((_QWORD *)v4 + 28) = sub_86810;
    *((_QWORD *)v4 + 29) = 0;
    *((_QWORD *)v4 + 31) = 32;
    v4[64] = 1;
    a1[54] = v3 + 1;
    if ( (_DWORD)v3 != 19 )
    {
      v5 = &a1[10 * v3 + 10];
      *((_QWORD *)v5 + 28) = sub_86894;
      *((_QWORD *)v5 + 29) = 0;
      *((_QWORD *)v5 + 31) = 4;
      v5[64] = 0;
      a1[54] = v3 + 2;
    }
  }
  return result;
}
```

```cpp title="macOS"
__int64 __fastcall sub_86810(__int64 a1, void *a2, size_t a3, size_t *a4)
{
  FILE *v7; // x0
  FILE *v8; // x22
  size_t v9; // x21

  *a4 = 0;
  v7 = fopen(__filename: "/dev/urandom", __mode: "rb");
  if ( v7 == nullptr )
    return 4294967236LL;
  v8 = v7;
  v9 = fread(__ptr: a2, __size: 1u, __nitems: a3, __stream: v7);
  fclose(a1: v8);
  if ( v9 != a3 )
    return 4294967236LL;
  *a4 = a3;
  return 0;
}
```

```cpp title="macOS"
__int64 __fastcall sub_86894(__int64 a1, __int64 *a2, unsigned __int64 a3, _QWORD *a4)
{
  __int64 v8; // [xsp+8h] [xbp-28h]

  v8 = sub_96FC0();
  *a4 = 0;
  if ( a3 >= 8 )
  {
    *a2 = v8;
    *a4 = 8;
  }
  return 0;
}
```

The macOS callback also contributes 8 bytes of entropy rather than the 4 bytes used by the Windows implementation, making the seed space 2⁶⁴ values, which is already far too large for a lookup table, even before accounting for ```/dev/urandom```.

# Exploitation

Now that we understand the vulnerability, the next question is how it can be exploited.

If the goal is to recover the NetProtect key purely from network traffic, we need to be able to reproduce the same DHM keypair generated by the EAC client so we can create a lookup table for all ~4.3 billion possible key pairs.

The following code does exactly that - 

```cpp
#define CHECK_MBEDTLS( Execute ) { int32_t result = Execute; if ( result != 0 ) { printf("%s - %d\n", #Execute, result ); return false; } }

int32_t entropy_source( uint32_t* data, uint32_t* output, size_t len, size_t* olen ) {
    *olen = 0;

    if ( len >= 4 ) {
        *output = *data;
        *olen = 4;
    }

    return 0;
}

bool setup_dhm_common( mbedtls_dhm_context* dhm_context ) {
    mbedtls_dhm_init( dhm_context );
    
    uint8_t p[] = MBEDTLS_DHM_RFC3526_MODP_2048_P_BIN;
    uint8_t g[] = MBEDTLS_DHM_RFC3526_MODP_2048_G_BIN;
    
    CHECK_MBEDTLS( mbedtls_mpi_read_binary( &dhm_context->P, p, sizeof( p ) ) );
    CHECK_MBEDTLS( mbedtls_mpi_read_binary( &dhm_context->G, g, sizeof( g ) ) );
    
    dhm_context->len = mbedtls_mpi_size( &dhm_context->P );
    
    return true;
}

bool setup_dhm_win( mbedtls_dhm_context* dhm_context, uint32_t seed ) {
    if ( !setup_dhm_common( dhm_context ) )
        return false;

    mbedtls_entropy_context entropy;
    mbedtls_entropy_init( &entropy );

    CHECK_MBEDTLS( mbedtls_entropy_add_source( &entropy, ( mbedtls_entropy_f_source_ptr )entropy_source, &seed, 4, MBEDTLS_ENTROPY_SOURCE_STRONG ) );
    
    mbedtls_ctr_drbg_context ctr_drbg;
    mbedtls_ctr_drbg_init( &ctr_drbg );

    CHECK_MBEDTLS( mbedtls_ctr_drbg_seed( &ctr_drbg, mbedtls_entropy_func, &entropy, NULL, 0 ) );
    
    uint8_t public_key[ 256 ] = {};
    
    CHECK_MBEDTLS( mbedtls_dhm_make_public( dhm_context, sizeof( public_key ), public_key, sizeof( public_key ), mbedtls_ctr_drbg_random, &ctr_drbg ) );
    
    return true;
}
```

## Lookup Table Generation

I do not know the exact mbedTLS version used by EAC, but I found that mbedTLS 2.7.16 reproduces the client's key generation correctly. Newer versions produce different output because the implementation of ```mbedtls_ctr_drbg``` has changed.

```MBEDTLS_NO_DEFAULT_ENTROPY_SOURCES``` must also be defined so that the ```mbedtls_ctr_drbg_context``` can be seeded in the same way as the EAC client.

Originally, I tried to create the lookup table using only my CPU, but even with a 7950X3D and a 12900K, I could only manage a few hundred to a few thousand brute forces per second even using more performant MPI libraries than the one in mbedTLS.

GPUs are far better suited for this workload because the brute-forcing can be parallelized across thousands of cores.

For a grand total of **$3.79**, I was able to rent eight RTX 4090's from Vast.ai and brute-force all ~4.3 billion keys in under ten minutes.

![](/assets/eac-handshake-analysis/c.jpeg)

The end result was a sorted 64-gigabyte lookup table -

![](/assets/eac-handshake-analysis/d.png)

which given the first 12 bytes of the client's DHM public key can resolve the seed that generated it with a binary search -

```cpp
#define ENTRY_SIZE 16
#define KEY_SIZE 12

#pragma pack( push, 1 )

struct key_entry {
    uint8_t key[ 12 ];
    uint32_t index;
};

#pragma pack( pop )

int64_t resolve_index( const uint8_t key[ KEY_SIZE ] ) {
    const std::filesystem::path path = "seed.bin";

    std::ifstream file = std::ifstream( path, std::ios::binary );

    if ( !file )
        return -1;

    uint64_t low = 0, high = std::filesystem::file_size( path ) / ENTRY_SIZE;

    while ( low < high ) {
        uint64_t middle = low + ( ( high - low ) / 2 );

        if ( !file.seekg( middle * ENTRY_SIZE, std::ios::beg ) )
            return -1;

        key_entry entry;

        if ( !file.read( ( char* )&entry, ENTRY_SIZE ) )
            return -1;

        int32_t cmp = memcmp( key, entry.key, KEY_SIZE );

        if ( cmp == 0 ) {
            return entry.index;
        }

        else if ( cmp < 0 ) {
            high = middle;
        }

        else {
            low = middle + 1;
        }
    }

    return -1;
}
```

# Undetectable Cheating

I am purposely leaving this part vague for now, but I may come back in the future and show some interesting real world usage of this exploit.

Obviously, being able to get the key that encrypts game traffic solely by reading network traffic is already enough to create an undetectable packet cheat, given you run it on an entirely different computer than the one running EAC.