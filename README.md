# SPBHashing.SqlClr

SQL Server CLR (SQLCLR) library exposing all **SPB** hashing models (`SPB128`, `SPB192`, `SPB256`, `SPB288`, `SPB384`, `SPB512`) and authenticated symmetric encryption/decryption (`SPBEncode`, `SPBDecode`, `SPBEncodeBytes`, `SPBDecodeBytes`) directly inside T-SQL queries.

## Features
- Targets **.NET Framework 4.8** (`net48`) for native SQL Server CLR hosting.
- Runs under **`PERMISSION_SET = SAFE`** (zero filesystem or network permissions required).
- Compatible with **SQL Server 2017 / 2019 / 2022** (`clr strict security` supported via `sys.sp_add_trusted_assembly`).
- 100% bit-for-bit compatible with the C# (`SPBHashing`, `SpbAlgorithm`) and C++ (`HashingSPB`) implementations, including full UTF-8 / Unicode / Persian support.

## Exposed SQL Functions

| Function | Signature | Description |
| :--- | :--- | :--- |
| `SPB128` | `dbo.SPB128(@input NVARCHAR(MAX)) -> NVARCHAR(32)` | 128-bit SPB hash (32 uppercase hex chars) |
| `SPB192` | `dbo.SPB192(@input NVARCHAR(MAX)) -> NVARCHAR(48)` | 192-bit SPB hash (48 uppercase hex chars) |
| `SPB256` | `dbo.SPB256(@input NVARCHAR(MAX)) -> NVARCHAR(64)` | 256-bit SPB hash (64 uppercase hex chars) |
| `SPB288` | `dbo.SPB288(@input NVARCHAR(MAX)) -> NVARCHAR(72)` | 288-bit SPB hash (72 uppercase hex chars) |
| `SPB384` | `dbo.SPB384(@input NVARCHAR(MAX)) -> NVARCHAR(96)` | 384-bit SPB hash (96 uppercase hex chars) |
| `SPB512` | `dbo.SPB512(@input NVARCHAR(MAX)) -> NVARCHAR(128)` | 512-bit SPB hash (128 uppercase hex chars) |
| `SPBHash` | `dbo.SPBHash(@algorithm NVARCHAR(16), @input NVARCHAR(MAX)) -> NVARCHAR(128)` | Unified `HASHBYTES`-style dispatcher (`SPB128`..`SPB512`) |
| `SPB512Bytes` | `dbo.SPB512Bytes(@data VARBINARY(MAX)) -> VARBINARY(64)` | Raw 64-byte SPB512 digest for binary data |
| `SPBEncode` | `dbo.SPBEncode(@plainText NVARCHAR(MAX), @key NVARCHAR(MAX)) -> NVARCHAR(MAX)` | Authenticated encryption of text (uppercase hex) |
| `SPBDecode` | `dbo.SPBDecode(@encryptedHex NVARCHAR(MAX), @key NVARCHAR(MAX)) -> NVARCHAR(MAX)` | Authenticated decryption of hex back to text |
| `SPBEncodeBytes` | `dbo.SPBEncodeBytes(@data VARBINARY(MAX), @key NVARCHAR(MAX)) -> VARBINARY(MAX)` | Authenticated encryption of binary/file blobs |
| `SPBDecodeBytes` | `dbo.SPBDecodeBytes(@encrypted VARBINARY(MAX), @key NVARCHAR(MAX)) -> VARBINARY(MAX)` | Authenticated decryption of binary/file blobs |

## Build & Install

1. Rebuild the Release DLL and regenerate `Install.sql`:
   ```powershell
   .\Generate-InstallSql.ps1
   ```
   *(Pass `-TargetDatabase YourDbName` to target a specific database instead of `master`.)*

2. Execute `Install.sql` in SSMS or via `sqlcmd`:
   ```powershell
   sqlcmd -S localhost -E -i Install.sql
   ```

3. To remove all functions and the assembly, execute `Uninstall.sql`.

## Usage Examples

```sql
-- Dedicated hash functions (accessible from any database when installed in master)
SELECT master.dbo.SPB128(N'hello') AS Hash128;
SELECT master.dbo.SPB192(N'hello') AS Hash192;
SELECT master.dbo.SPB256(N'hello') AS Hash256;
SELECT master.dbo.SPB288(N'hello') AS Hash288;
SELECT master.dbo.SPB384(N'hello') AS Hash384;
SELECT master.dbo.SPB512(N'hello') AS Hash512;

-- Unified HASHBYTES-style call
SELECT master.dbo.SPBHash(N'SPB256', N'hello') AS UnifiedHash;

-- Text encryption & decryption (supports full Unicode)
DECLARE @enc NVARCHAR(MAX) = master.dbo.SPBEncode(N'Secret message', N'MyKey');
SELECT @enc AS EncryptedHex, master.dbo.SPBDecode(@enc, N'MyKey') AS DecryptedText;

-- Binary / file blob encryption & decryption
DECLARE @bin VARBINARY(MAX) = 0xDEADBEEF01020304;
DECLARE @encBin VARBINARY(MAX) = master.dbo.SPBEncodeBytes(@bin, N'MyKey');
SELECT master.dbo.SPBDecodeBytes(@encBin, N'MyKey') AS DecryptedBinary;
```
