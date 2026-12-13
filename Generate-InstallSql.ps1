# Builds SPBHashing.SqlClr (Release, net48) and generates a self-contained Install.sql
# with the compiled assembly embedded as a hexadecimal binary literal.
param(
    [string]$TargetDatabase = "master"
)

$ErrorActionPreference = "Stop"
$ProjectDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$CsprojPath = Join-Path $ProjectDir "SPBHashing.SqlClr.csproj"
$DllPath = Join-Path $ProjectDir "bin\Release\net48\SPBHashing.SqlClr.dll"
$InstallSqlPath = Join-Path $ProjectDir "Install.sql"

Write-Host "Building SPBHashing.SqlClr (Release / net48)..."
dotnet build -c Release $CsprojPath
if ($LASTEXITCODE -ne 0) { throw "Build failed." }
if (-not (Test-Path $DllPath)) { throw "Compiled DLL not found at $DllPath" }

$dllBytes = [System.IO.File]::ReadAllBytes($DllPath)
$hex = [System.BitConverter]::ToString($dllBytes).Replace("-", "")

# Compute SHA-512 hash of the assembly for sys.sp_add_trusted_assembly (SQL Server 2017+ clr strict security)
$sha512 = [System.Security.Cryptography.SHA512]::Create()
$hashBytes = $sha512.ComputeHash($dllBytes)
$sha512.Dispose()
$hashHex = [System.BitConverter]::ToString($hashBytes).Replace("-", "")

$sql = @"
-- ============================================================================
-- SPBHashing.SqlClr - Self-Contained Installation Script for SQL Server
-- Supports SQL Server 2017, 2019, and 2022 (compatible with clr strict security).
-- Registers all SPB hash variants (128/192/256/288/384/512) and SPB encoding/decoding
-- under PERMISSION_SET = SAFE.
-- ============================================================================

-- 1. Enable CLR integration on the SQL Server instance (requires sysadmin)
EXEC sp_configure 'show advanced options', 1;
RECONFIGURE;
EXEC sp_configure 'clr enabled', 1;
RECONFIGURE;
GO

-- 2. Register assembly SHA-512 hash as a trusted assembly in master (SQL Server 2017+)
USE [master];
GO

DECLARE @trustedHash VARBINARY(64) = 0x$hashHex;
IF NOT EXISTS (SELECT 1 FROM sys.trusted_assemblies WHERE [hash] = @trustedHash)
BEGIN
    EXEC sys.sp_add_trusted_assembly
        @hash = @trustedHash,
        @description = N'SPBHashing.SqlClr v1.0.1';
END
GO

-- 3. Drop existing functions and assembly in target database (idempotent upgrade)
USE [$TargetDatabase];
GO

IF OBJECT_ID(N'dbo.SPB128', N'FS') IS NOT NULL DROP FUNCTION dbo.SPB128;
IF OBJECT_ID(N'dbo.SPB192', N'FS') IS NOT NULL DROP FUNCTION dbo.SPB192;
IF OBJECT_ID(N'dbo.SPB256', N'FS') IS NOT NULL DROP FUNCTION dbo.SPB256;
IF OBJECT_ID(N'dbo.SPB288', N'FS') IS NOT NULL DROP FUNCTION dbo.SPB288;
IF OBJECT_ID(N'dbo.SPB384', N'FS') IS NOT NULL DROP FUNCTION dbo.SPB384;
IF OBJECT_ID(N'dbo.SPB512', N'FS') IS NOT NULL DROP FUNCTION dbo.SPB512;
IF OBJECT_ID(N'dbo.SPBHash', N'FS') IS NOT NULL DROP FUNCTION dbo.SPBHash;
IF OBJECT_ID(N'dbo.SPB512Bytes', N'FS') IS NOT NULL DROP FUNCTION dbo.SPB512Bytes;
IF OBJECT_ID(N'dbo.SPBEncode', N'FS') IS NOT NULL DROP FUNCTION dbo.SPBEncode;
IF OBJECT_ID(N'dbo.SPBDecode', N'FS') IS NOT NULL DROP FUNCTION dbo.SPBDecode;
IF OBJECT_ID(N'dbo.SPBEncodeBytes', N'FS') IS NOT NULL DROP FUNCTION dbo.SPBEncodeBytes;
IF OBJECT_ID(N'dbo.SPBDecodeBytes', N'FS') IS NOT NULL DROP FUNCTION dbo.SPBDecodeBytes;
GO

IF EXISTS (SELECT 1 FROM sys.assemblies WHERE name = N'SPBHashingSqlClr')
BEGIN
    DROP ASSEMBLY SPBHashingSqlClr;
END
GO

-- 4. Create SAFE CLR assembly from embedded binary payload (no NTFS permissions needed)
CREATE ASSEMBLY SPBHashingSqlClr
AUTHORIZATION [dbo]
FROM 0x$hex
WITH PERMISSION_SET = SAFE;
GO

-- 5. Create SQL scalar functions for all SPB hash variants and encoding/decoding
CREATE FUNCTION dbo.SPB128(@input NVARCHAR(MAX))
RETURNS NVARCHAR(32)
AS EXTERNAL NAME SPBHashingSqlClr.[SPBHashing.SqlClr.SpbSqlFunctions].SPB128;
GO

CREATE FUNCTION dbo.SPB192(@input NVARCHAR(MAX))
RETURNS NVARCHAR(48)
AS EXTERNAL NAME SPBHashingSqlClr.[SPBHashing.SqlClr.SpbSqlFunctions].SPB192;
GO

CREATE FUNCTION dbo.SPB256(@input NVARCHAR(MAX))
RETURNS NVARCHAR(64)
AS EXTERNAL NAME SPBHashingSqlClr.[SPBHashing.SqlClr.SpbSqlFunctions].SPB256;
GO

CREATE FUNCTION dbo.SPB288(@input NVARCHAR(MAX))
RETURNS NVARCHAR(72)
AS EXTERNAL NAME SPBHashingSqlClr.[SPBHashing.SqlClr.SpbSqlFunctions].SPB288;
GO

CREATE FUNCTION dbo.SPB384(@input NVARCHAR(MAX))
RETURNS NVARCHAR(96)
AS EXTERNAL NAME SPBHashingSqlClr.[SPBHashing.SqlClr.SpbSqlFunctions].SPB384;
GO

CREATE FUNCTION dbo.SPB512(@input NVARCHAR(MAX))
RETURNS NVARCHAR(128)
AS EXTERNAL NAME SPBHashingSqlClr.[SPBHashing.SqlClr.SpbSqlFunctions].SPB512;
GO

CREATE FUNCTION dbo.SPBHash(@algorithm NVARCHAR(16), @input NVARCHAR(MAX))
RETURNS NVARCHAR(128)
AS EXTERNAL NAME SPBHashingSqlClr.[SPBHashing.SqlClr.SpbSqlFunctions].SPBHash;
GO

CREATE FUNCTION dbo.SPB512Bytes(@data VARBINARY(MAX))
RETURNS VARBINARY(64)
AS EXTERNAL NAME SPBHashingSqlClr.[SPBHashing.SqlClr.SpbSqlFunctions].SPB512Bytes;
GO

CREATE FUNCTION dbo.SPBEncode(@plainText NVARCHAR(MAX), @key NVARCHAR(MAX))
RETURNS NVARCHAR(MAX)
AS EXTERNAL NAME SPBHashingSqlClr.[SPBHashing.SqlClr.SpbSqlFunctions].SPBEncode;
GO

CREATE FUNCTION dbo.SPBDecode(@encryptedHex NVARCHAR(MAX), @key NVARCHAR(MAX))
RETURNS NVARCHAR(MAX)
AS EXTERNAL NAME SPBHashingSqlClr.[SPBHashing.SqlClr.SpbSqlFunctions].SPBDecode;
GO

CREATE FUNCTION dbo.SPBEncodeBytes(@data VARBINARY(MAX), @key NVARCHAR(MAX))
RETURNS VARBINARY(MAX)
AS EXTERNAL NAME SPBHashingSqlClr.[SPBHashing.SqlClr.SpbSqlFunctions].SPBEncodeBytes;
GO

CREATE FUNCTION dbo.SPBDecodeBytes(@encrypted VARBINARY(MAX), @key NVARCHAR(MAX))
RETURNS VARBINARY(MAX)
AS EXTERNAL NAME SPBHashingSqlClr.[SPBHashing.SqlClr.SpbSqlFunctions].SPBDecodeBytes;
GO

PRINT N'SPBHashing.SqlClr installed successfully into [$TargetDatabase].';
GO
"@

[System.IO.File]::WriteAllText($InstallSqlPath, $sql, (New-Object System.Text.UTF8Encoding($false)))
Write-Host "Generated $InstallSqlPath ($($dllBytes.Length) bytes DLL, SHA-512: $hashHex)"
