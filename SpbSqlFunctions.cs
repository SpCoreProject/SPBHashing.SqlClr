using System;
using System.Data.SqlTypes;
using Microsoft.SqlServer.Server;

namespace SPBHashing.SqlClr
{
    /// <summary>
    /// SQL Server CLR scalar functions exposing all SPB hash variants (128/192/256/288/384/512)
    /// and SPB authenticated encoding/decoding for text and binary (VARBINARY) values.
    /// </summary>
    public static class SpbSqlFunctions
    {
        /// <summary>
        /// Computes the 128-bit SPB128 hash of a Unicode string (UTF-8 encoded) and returns a 32-char uppercase hex string.
        /// </summary>
        [SqlFunction(IsDeterministic = true, IsPrecise = true, DataAccess = DataAccessKind.None)]
        public static SqlString SPB128(SqlString input)
        {
            if (input.IsNull)
                return SqlString.Null;

            return new SqlString(SPBHashing.SqlClr.SPB128.Hash(input.Value));
        }

        /// <summary>
        /// Computes the 192-bit SPB192 hash of a Unicode string (UTF-8 encoded) and returns a 48-char uppercase hex string.
        /// </summary>
        [SqlFunction(IsDeterministic = true, IsPrecise = true, DataAccess = DataAccessKind.None)]
        public static SqlString SPB192(SqlString input)
        {
            if (input.IsNull)
                return SqlString.Null;

            return new SqlString(SPBHashing.SqlClr.SPB192.Hash(input.Value));
        }

        /// <summary>
        /// Computes the 256-bit SPB256 hash of a Unicode string (UTF-8 encoded) and returns a 64-char uppercase hex string.
        /// </summary>
        [SqlFunction(IsDeterministic = true, IsPrecise = true, DataAccess = DataAccessKind.None)]
        public static SqlString SPB256(SqlString input)
        {
            if (input.IsNull)
                return SqlString.Null;

            return new SqlString(SPBHashing.SqlClr.SPB256.Hash(input.Value));
        }

        /// <summary>
        /// Computes the 288-bit SPB288 hash of a Unicode string (UTF-8 encoded) and returns a 72-char uppercase hex string.
        /// </summary>
        [SqlFunction(IsDeterministic = true, IsPrecise = true, DataAccess = DataAccessKind.None)]
        public static SqlString SPB288(SqlString input)
        {
            if (input.IsNull)
                return SqlString.Null;

            return new SqlString(SPBHashing.SqlClr.SPB288.Hash(input.Value));
        }

        /// <summary>
        /// Computes the 384-bit SPB384 hash of a Unicode string (UTF-8 encoded) and returns a 96-char uppercase hex string.
        /// </summary>
        [SqlFunction(IsDeterministic = true, IsPrecise = true, DataAccess = DataAccessKind.None)]
        public static SqlString SPB384(SqlString input)
        {
            if (input.IsNull)
                return SqlString.Null;

            return new SqlString(SPBHashing.SqlClr.SPB384.Hash(input.Value));
        }

        /// <summary>
        /// Computes the 512-bit SPB512 hash of a Unicode string (UTF-8 encoded) and returns a 128-char uppercase hex string.
        /// </summary>
        [SqlFunction(IsDeterministic = true, IsPrecise = true, DataAccess = DataAccessKind.None)]
        public static SqlString SPB512(SqlString input)
        {
            if (input.IsNull)
                return SqlString.Null;

            return new SqlString(SPBHashing.SqlClr.SPB512.Hash(input.Value));
        }

        /// <summary>
        /// Unified HASHBYTES-style dispatcher supporting SPB128, SPB192, SPB256, SPB288, SPB384, and SPB512.
        /// Accepts algorithm names with or without the "SPB" prefix (case-insensitive), e.g., 'SPB256' or '256'.
        /// </summary>
        [SqlFunction(IsDeterministic = true, IsPrecise = true, DataAccess = DataAccessKind.None)]
        public static SqlString SPBHash(SqlString algorithm, SqlString input)
        {
            if (algorithm.IsNull || input.IsNull)
                return SqlString.Null;

            string mode = algorithm.Value.Trim().ToUpperInvariant();
            switch (mode)
            {
                case "128":
                case "SPB128":
                case "SPB_128":
                    return new SqlString(SPBHashing.SqlClr.SPB128.Hash(input.Value));
                case "192":
                case "SPB192":
                case "SPB_192":
                    return new SqlString(SPBHashing.SqlClr.SPB192.Hash(input.Value));
                case "256":
                case "SPB256":
                case "SPB_256":
                    return new SqlString(SPBHashing.SqlClr.SPB256.Hash(input.Value));
                case "288":
                case "SPB288":
                case "SPB_288":
                    return new SqlString(SPBHashing.SqlClr.SPB288.Hash(input.Value));
                case "384":
                case "SPB384":
                case "SPB_384":
                    return new SqlString(SPBHashing.SqlClr.SPB384.Hash(input.Value));
                case "512":
                case "SPB512":
                case "SPB_512":
                    return new SqlString(SPBHashing.SqlClr.SPB512.Hash(input.Value));
                default:
                    throw new ArgumentException("Unsupported SPB algorithm. Supported values: SPB128, SPB192, SPB256, SPB288, SPB384, SPB512.");
            }
        }

        /// <summary>
        /// Computes the raw 64-byte (512-bit) SPB512 digest of a VARBINARY value.
        /// </summary>
        [SqlFunction(IsDeterministic = true, IsPrecise = true, DataAccess = DataAccessKind.None)]
        public static SqlBytes SPB512Bytes(SqlBytes data)
        {
            if (data.IsNull)
                return SqlBytes.Null;

            return new SqlBytes(SPBHashing.SqlClr.SPB512.HashBytes(data.Value));
        }

        /// <summary>
        /// Encrypts a Unicode text string using SPBEncoding with a random nonce and returns an uppercase hex string.
        /// Marked non-deterministic because each call generates a fresh cryptographic nonce.
        /// </summary>
        [SqlFunction(IsDeterministic = false, IsPrecise = true, DataAccess = DataAccessKind.None)]
        public static SqlString SPBEncode(SqlString plainText, SqlString key)
        {
            if (plainText.IsNull || key.IsNull)
                return SqlString.Null;

            return new SqlString(SPBEncoding.EncodeText(plainText.Value, key.Value));
        }

        /// <summary>
        /// Verifies the MAC tag and decrypts an SPB-encoded hex string back into its original Unicode text.
        /// </summary>
        [SqlFunction(IsDeterministic = true, IsPrecise = true, DataAccess = DataAccessKind.None)]
        public static SqlString SPBDecode(SqlString encryptedHex, SqlString key)
        {
            if (encryptedHex.IsNull || key.IsNull)
                return SqlString.Null;

            return new SqlString(SPBDecoding.DecodeText(encryptedHex.Value, key.Value));
        }

        /// <summary>
        /// Encrypts a VARBINARY value (such as a file stored in SQL Server) using SPBEncoding with a random nonce.
        /// Marked non-deterministic because each call generates a fresh cryptographic nonce.
        /// </summary>
        [SqlFunction(IsDeterministic = false, IsPrecise = true, DataAccess = DataAccessKind.None)]
        public static SqlBytes SPBEncodeBytes(SqlBytes data, SqlString key)
        {
            if (data.IsNull || key.IsNull)
                return SqlBytes.Null;

            return new SqlBytes(SPBEncoding.EncodeBytes(data.Value, key.Value));
        }

        /// <summary>
        /// Verifies the MAC tag and decrypts an SPB-encoded VARBINARY value back into its original binary bytes.
        /// </summary>
        [SqlFunction(IsDeterministic = true, IsPrecise = true, DataAccess = DataAccessKind.None)]
        public static SqlBytes SPBDecodeBytes(SqlBytes encrypted, SqlString key)
        {
            if (encrypted.IsNull || key.IsNull)
                return SqlBytes.Null;

            return new SqlBytes(SPBDecoding.DecodeBytes(encrypted.Value, key.Value));
        }
    }
}
