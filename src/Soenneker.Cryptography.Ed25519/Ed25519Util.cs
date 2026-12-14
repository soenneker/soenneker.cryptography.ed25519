using Org.BouncyCastle.Crypto.Parameters;
using Ed25519Algorithm = Org.BouncyCastle.Math.EC.Rfc8032.Ed25519.Algorithm;
using Soenneker.Extensions.String;
using System;
using System.Buffers;
using System.Text;
using System.Diagnostics.Contracts;
using System.Security.Cryptography;

namespace Soenneker.Cryptography.Ed25519;

/// <summary>
/// Provides utility methods for verifying Ed25519 digital signatures using public keys and messages encoded in base64
/// or as byte arrays.
/// </summary>
/// <remarks>This class is intended for scenarios where Ed25519 signature verification is required, such as
/// validating messages or data integrity. All methods are static and thread-safe. The class does not provide key
/// generation or signing functionality; it focuses solely on signature verification. Methods return <see
/// langword="true"/> if the signature is valid for the given message and public key; otherwise, <see
/// langword="false"/>. Invalid or improperly formatted inputs will result in a <see langword="false"/> return value
/// rather than an exception.</remarks>
public static class Ed25519Util
{
    private const int _publicKeySize = 32;
    private const int _signatureSize = 64;

    /// <summary>
    /// Verifies ed25519.
    /// </summary>
    /// <param name="publicKeyBase64">The public key used to verify the signature, encoded as a base64 string. Must not be null or empty.</param>
    /// <param name="signatureBase64">The signature to verify, encoded as a base64 string. Must not be null or empty.</param>
    /// <param name="message">The message whose signature is to be verified. Must not be null, empty, or consist only of whitespace.</param>
    /// <returns>true if the signature is valid for the specified message and public key; otherwise, false.</returns>
    /// <remarks>This method performs input validation and returns false if the message is null, empty, or
    /// consists only of whitespace. For improved performance when working with large messages, consider using the
    /// overload that accepts a byte array.</remarks>
    [Pure]
    public static bool Verify(string publicKeyBase64, string signatureBase64, string message)
    {
        if (message.IsNullOrWhiteSpace())
            return false;

        return VerifyCore(publicKeyBase64, signatureBase64, default, message);
    }

    /// <summary>
    /// Verifies that the specified signature is valid for the given message using the provided Ed25519 public key.
    /// </summary>
    /// <remarks>This method returns false if any input is invalid or if the signature verification fails. The
    /// verification uses the Ed25519 algorithm and does not throw exceptions for invalid input or failed
    /// verification.</remarks>
    /// <param name="publicKeyBase64">The Ed25519 public key encoded as a Base64 string. Must not be null, empty, or contain whitespace only.</param>
    /// <param name="signatureBase64">The signature to verify, encoded as a Base64 string. Must not be null, empty, or contain whitespace only.</param>
    /// <param name="messageBytes">The message data as a byte array. Must not be null or empty.</param>
    /// <returns>true if the signature is valid for the message and public key; otherwise, false.</returns>
    [Pure]
    public static bool Verify(string publicKeyBase64, string signatureBase64, byte[] messageBytes)
    {
        if (messageBytes is null || messageBytes.Length == 0)
            return false;

        return VerifyCore(publicKeyBase64, signatureBase64, messageBytes, null);
    }

    private static bool VerifyCore(string publicKeyBase64, string signatureBase64, ReadOnlySpan<byte> messageBytes, string? text)
    {
        if (publicKeyBase64.IsNullOrWhiteSpace() || signatureBase64.IsNullOrWhiteSpace())
            return false;

        Span<byte> pubKey = stackalloc byte[_publicKeySize];
        Span<byte> sig = stackalloc byte[_signatureSize];

        try
        {
            if (!TryDecodeBase64Fixed(publicKeyBase64, pubKey, _publicKeySize))
                return false;

            if (!TryDecodeBase64Fixed(signatureBase64, sig, _signatureSize))
                return false;

            var keyParam = new Ed25519PublicKeyParameters(pubKey);
            if (text is null)
                return keyParam.Verify(Ed25519Algorithm.Ed25519, null, messageBytes, sig);

            int capacity = text.Length <= 341 ? text.Length * 3 : Encoding.UTF8.GetByteCount(text);
            byte[]? rented = null;
            Span<byte> utf8 = capacity <= 1024 ? stackalloc byte[capacity] : (rented = ArrayPool<byte>.Shared.Rent(capacity)).AsSpan(0, capacity);
            try
            {
                int written = Encoding.UTF8.GetBytes(text, utf8);
                return keyParam.Verify(Ed25519Algorithm.Ed25519, null, utf8[..written], sig);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(utf8);
                if (rented is not null)
                    ArrayPool<byte>.Shared.Return(rented);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pubKey);
            CryptographicOperations.ZeroMemory(sig);
        }
    }

    private static bool TryDecodeBase64Fixed(string base64, Span<byte> destination, int expectedLength)
    {
        return Convert.TryFromBase64String(base64, destination.Slice(0, expectedLength), out int written) && written == expectedLength;
    }
}
