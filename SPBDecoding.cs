using System;
using System.Security.Cryptography;
using System.Text;

namespace SPBHashing.SqlClr
{
    /// <summary>
    /// Authenticated symmetric decryption (verify-before-decrypt) powered by SPB512.
    /// Designed for SQL Server CLR SAFE permission set (pure in-memory operations, no filesystem access).
    /// </summary>
    public class SPBDecoding
    {
        /// <summary>
        /// Verifies the authentication tag and decrypts a hexadecimal string back into its original UTF-8 text.
        /// </summary>
        public static string DecodeText(string encryptedHex, string key)
        {
            if (encryptedHex == null)
                throw new ArgumentNullException(nameof(encryptedHex));

            byte[] encryptedBytes = HexToBytes(encryptedHex);
            byte[] plainBytes = DecodeBytes(encryptedBytes, key);
            return Encoding.UTF8.GetString(plainBytes);
        }

        /// <summary>
        /// Verifies the authentication tag in constant time and decrypts raw SPB-encrypted bytes.
        /// </summary>
        public static byte[] DecodeBytes(byte[] encryptedBytes, string key)
        {
            if (encryptedBytes == null)
                throw new ArgumentNullException(nameof(encryptedBytes));
            if (string.IsNullOrEmpty(key))
                throw new ArgumentException("Key cannot be null or empty.", nameof(key));
            if (encryptedBytes.Length < SPBEncoding.HeaderSize + SPBEncoding.TagSize)
                throw new CryptographicException("Encrypted data is invalid or truncated.");

            ValidateHeader(encryptedBytes, 0);

            byte[] header = new byte[SPBEncoding.HeaderSize];
            Buffer.BlockCopy(encryptedBytes, 0, header, 0, SPBEncoding.HeaderSize);

            byte[] nonce = new byte[SPBEncoding.NonceSize];
            Buffer.BlockCopy(encryptedBytes, 5, nonce, 0, SPBEncoding.NonceSize);

            int cipherLength = encryptedBytes.Length - SPBEncoding.HeaderSize - SPBEncoding.TagSize;
            byte[] keyBytes = Encoding.UTF8.GetBytes(key);
            byte[] encKey = SPBEncoding.DeriveEncKey(keyBytes, nonce);
            byte[] macKey = SPBEncoding.DeriveMacKey(keyBytes, nonce);

            // Pass 1: Verify MAC tag before decrypting
            byte[] macState = SPBEncoding.InitMac(macKey, header);
            ulong chunkIndex = 0;
            int offset = 0;
            while (offset < cipherLength)
            {
                int chunkLen = Math.Min(SPBEncoding.ChunkSize, cipherLength - offset);
                macState = SPBEncoding.UpdateMac(macState, macKey, chunkIndex, encryptedBytes, SPBEncoding.HeaderSize + offset, chunkLen);
                offset += chunkLen;
                chunkIndex++;
            }

            byte[] expectedTag = SPBEncoding.FinalizeMac(macState, macKey, (ulong)cipherLength);
            if (!ConstantTimeEquals(expectedTag, 0, encryptedBytes, SPBEncoding.HeaderSize + cipherLength, SPBEncoding.TagSize))
                throw new CryptographicException("Invalid key or corrupted data.");

            // Pass 2: Decrypt verified ciphertext
            byte[] plainBytes = new byte[cipherLength];
            byte[] ksInput = new byte[64 + SPBEncoding.NonceSize + 8];
            Buffer.BlockCopy(encKey, 0, ksInput, 0, 64);
            Buffer.BlockCopy(nonce, 0, ksInput, 64, SPBEncoding.NonceSize);

            ulong blockCounter = 0;
            offset = 0;
            while (offset < cipherLength)
            {
                int chunkLen = Math.Min(SPBEncoding.ChunkSize, cipherLength - offset);
                SPBEncoding.TransformChunk(encryptedBytes, SPBEncoding.HeaderSize + offset, plainBytes, offset, chunkLen, ksInput, ref blockCounter);
                offset += chunkLen;
            }

            return plainBytes;
        }

        private static void ValidateHeader(byte[] buffer, int offset)
        {
            if (buffer[offset] != SPBEncoding.Magic[0] ||
                buffer[offset + 1] != SPBEncoding.Magic[1] ||
                buffer[offset + 2] != SPBEncoding.Magic[2] ||
                buffer[offset + 3] != SPBEncoding.Magic[3])
            {
                throw new CryptographicException("Invalid SPB encrypted format.");
            }

            if (buffer[offset + 4] != SPBEncoding.FormatVersion)
            {
                throw new CryptographicException("Unsupported SPB encrypted format version.");
            }
        }

        private static bool ConstantTimeEquals(byte[] a, int aOffset, byte[] b, int bOffset, int length)
        {
            int diff = 0;
            for (int i = 0; i < length; i++)
            {
                diff |= a[aOffset + i] ^ b[bOffset + i];
            }
            return diff == 0;
        }

        private static byte[] HexToBytes(string hex)
        {
            string trimmed = hex.Trim();
            if (trimmed.Length == 0 || (trimmed.Length % 2) != 0)
                throw new FormatException("Encrypted hex string has an invalid length.");

            byte[] bytes = new byte[trimmed.Length / 2];
            for (int i = 0; i < bytes.Length; i++)
            {
                int hi = HexVal(trimmed[i * 2]);
                int lo = HexVal(trimmed[i * 2 + 1]);
                if (hi < 0 || lo < 0)
                    throw new FormatException("Encrypted string contains invalid hexadecimal characters.");
                bytes[i] = (byte)((hi << 4) | lo);
            }
            return bytes;
        }

        private static int HexVal(char c)
        {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            return -1;
        }
    }
}
