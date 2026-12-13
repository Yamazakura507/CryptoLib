namespace IKP.Client.Crypto.Models
{
    /// <summary>
    /// The state of the encryption of the data of the client.
    /// </summary>
    public sealed class CryptoSettings
    {
        /// <summary>
        /// Gets or sets a value indicating whether the data of the client is encrypted.
        /// The encryption is disabled by default, as it is required after the installation of the client.
        /// </summary>
        public bool IsEnabled { get; set; }
    }
}
