using IKP.Client.Crypto.Models;
using Kuznyechik;
using System.Security.Cryptography;

namespace IKP.Client.Crypto;

/// <summary>
/// Encrypts and decrypts the data of the client with the algorithm "Kuznyechik"
/// (GOST R 34.12-2015).
/// </summary>
public sealed class CryptoService
{
    /// <summary>
    /// The length of the key in bytes.
    /// </summary>
    public const int KeyLength = 32;

    private readonly CryptoSettings settings;

    /// <summary>
    /// Initializes a new instance of the <see cref="CryptoService"/> class.
    /// </summary>
    /// <param name="settings">The state of the encryption.</param>
    public CryptoService(CryptoSettings settings)
    {
        this.settings = settings;
    }

    /// <summary>
    /// Generates a new random key.
    /// </summary>
    /// <returns>The key of the encryption.</returns>
    public static byte[] GenerateKey()
    {
        byte[] key = new byte[KeyLength];

        RandomNumberGenerator.Fill(key);

        return key;
    }

    /// <summary>
    /// Encrypts the content when the encryption is enabled.
    /// </summary>
    /// <param name="content">The content that is encrypted.</param>
    /// <param name="key">The key of the encryption.</param>
    /// <returns>The encrypted content or the original content when the encryption is disabled.</returns>
    public byte[] Encrypt(byte[] content, byte[] key)
    {
        if (!settings.IsEnabled) return content;

        byte[] buffer = (byte[])content.Clone();

        new Scrambler(ValidateKey(key)).Encrypt(ref buffer);

        return buffer;
    }

    /// <summary>
    /// Decrypts the content when the encryption is enabled.
    /// </summary>
    /// <param name="content">The content that is decrypted.</param>
    /// <param name="key">The key of the encryption.</param>
    /// <returns>The decrypted content or the original content when the encryption is disabled.</returns>
    public byte[] Decrypt(byte[] content, byte[] key)
    {
        if (!settings.IsEnabled) return content;

        byte[] buffer = (byte[])content.Clone();

        new Scrambler(ValidateKey(key)).Decrypt(ref buffer);

        return buffer;
    }

    /// <summary>
    /// Encrypts the content of a file.
    /// </summary>
    /// <param name="source">The stream with the content.</param>
    /// <param name="target">The stream that receives the encrypted content.</param>
    /// <param name="key">The key of the encryption.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    public async Task EncryptAsync(Stream source, Stream target, byte[] key, CancellationToken cancellationToken = default)
    {
        if (!settings.IsEnabled)
        {
            await source.CopyToAsync(target, cancellationToken).ConfigureAwait(false);

            return;
        }

        using MemoryStream buffer = new();

        await source.CopyToAsync(buffer, cancellationToken).ConfigureAwait(false);

        byte[] content = buffer.ToArray();

        new Scrambler(ValidateKey(key)).Encrypt(ref content);

        await target.WriteAsync(content, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Decrypts the content of a file.
    /// </summary>
    /// <param name="source">The stream with the content.</param>
    /// <param name="target">The stream that receives the decrypted content.</param>
    /// <param name="key">The key of the encryption.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    public async Task DecryptAsync(Stream source, Stream target, byte[] key, CancellationToken cancellationToken = default)
    {
        if (!settings.IsEnabled)
        {
            await source.CopyToAsync(target, cancellationToken).ConfigureAwait(false);

            return;
        }

        using MemoryStream buffer = new();

        await source.CopyToAsync(buffer, cancellationToken).ConfigureAwait(false);

        byte[] content = buffer.ToArray();

        new Scrambler(ValidateKey(key)).Decrypt(ref content);

        await target.WriteAsync(content, cancellationToken).ConfigureAwait(false);
    }

    private static byte[] ValidateKey(byte[] key)
    {
        if (key.Length != KeyLength)
        {
            throw new ArgumentException($"The key of the encryption must be {KeyLength} bytes long.", nameof(key));
        }

        return key;
    }
}
