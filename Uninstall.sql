-- ============================================================================
-- SPBHashing.SqlClr - Uninstall Script for SQL Server
-- Drops all SPB SQLCLR scalar functions, the assembly, and removes its hash
-- from sys.trusted_assemblies.
-- ============================================================================

USE [master];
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
    DECLARE @asmHash VARBINARY(64);
    SELECT @asmHash = HASHBYTES('SHA2_512', af.content)
    FROM sys.assemblies a
    INNER JOIN sys.assembly_files af ON a.assembly_id = af.assembly_id
    WHERE a.name = N'SPBHashingSqlClr' AND af.file_id = 1;

    DROP ASSEMBLY SPBHashingSqlClr;

    IF @asmHash IS NOT NULL AND EXISTS (SELECT 1 FROM sys.trusted_assemblies WHERE hash = @asmHash)
    BEGIN
        EXEC sys.sp_drop_trusted_assembly @hash = @asmHash;
    END
END
GO

PRINT N'SPBHashing.SqlClr has been uninstalled cleanly.';
GO
