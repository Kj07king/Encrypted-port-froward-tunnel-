import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Base64;

// I create a public class named Tunnel code that cannot be extended because I used final.The code acts as the core crypotgraphics part which is shared boht by the client file and server file
public final class Tunnel {
    // The code specifies the AES in Counter Mode with no padding by using AES, which provides
    // both confidentiality through encryption and integrity and authenticity through authentication tag)
    static final String CIPHER_ALGO = "AES/GCM/NoPadding";
    //The code sets the nonce size to 12 bytes which is 96 bits. AS this is the recommended size for AES-GCM
    static final int NONCE_LENGTH = 12;
    // The code sets the GCM authentication tag size to 128 bits or 16 bytes to help detect tampering or wrong keys
    static final int TAG_LENGTH_BITS = 128;
    // The code helps limit a single unencrypted payload chunk at 65,536 bytes to fix memory and frame size
    static final int MAX_PLAINTEXT_FRAME = 65536;
    // The code line is used to set the maximum allowed wire frame size  to 65,580 bytes by adding 65,536 + 12 + 32 as a safety limit when reading length prefixed frames from the TCP stream
    static final int MAX_WIRE_FRAME = MAX_PLAINTEXT_FRAME + NONCE_LENGTH + 32;
    // This code makes a single shared cryptographic PRNG aclled SecureRandom for generating fresh random nonces
    private static final SecureRandom RANDOM = new SecureRandom();
    // The code holds the symmetric AES key `SecretKey` used by this code instance which works from both encryption and decryption
    private final SecretKey key;
    // Here i created a constructor that receives a SecretKey which is loaded from tunnel.key and stores it in this.key
    public Tunnel(SecretKey key) {
        // this code allocates the SecretKey parameter to the field this.key
        this.key = key;
    }


//The code loads a base64-encoded 16/32-byte key string and declares a public static method loadKey taking a filesystem Path and throwing IOException on read errors
     public static SecretKey loadKey(Path keyPath) throws IOException {
        // This line reads all bytes from keyPath into a byte[] array called raw
        byte[] raw = Files.readAllBytes(keyPath);
        // The code checks if the file itself is already a raw 16 byte (AES 128) or 32 byte (AES 256) key
        if (raw.length == 16 || raw.length == 32) {
            // The code is used to wrap the raw key bytes in  the SecretKeySpec. Which then configures it for the AES algorithm and returns it
            return new SecretKeySpec(raw, "AES");
        } 
         // This code Converts the raw bytes to a UTF-8 string and removes leading whitespace or newlines 
        String trimmed = new String(raw, StandardCharsets.UTF_8).trim();
         // This line decodes the trimmed Base64 text into raw key bytes called decoded
        byte[] decoded = Base64.getDecoder().decode(trimmed);
         // This line of code checks the decoded key is neither 16 bytes nor 32 bytes to rejecting invalid key sizes
        if (decoded.length != 16 && decoded.length != 32) {
            // Here the code throws a  IllegalArgumentException with a descriptive message showing the actual decoded byte count
            throw new IllegalArgumentException(
                    "Decoded AES key must be 16 or 32 bytes, got " + decoded.length);
        }
         // The code wraps the valid decoded 16 or 32 byte key in an AES SecretKeySpec  and returns it
        return new SecretKeySpec(decoded, "AES");
        
    }
    // The code create a public static method called generateKeyFile that writes a new AES-256 key file to called outPath
    public static void generateKeyFile(Path outPath) throws IOException {
        // The code puts a 32 byte array for a 256 bit AES key
        byte[] keyBytes = new byte[32];
        // Then the code fills keyBytes with cryptographically strong random bytes using RANDOM
        RANDOM.nextBytes(keyBytes);
        //The code encodes the random key bytes as Base64 UTF-8 text and writes the file at outPath
        Files.write(outPath, Base64.getEncoder().encodeToString(keyBytes).getBytes(StandardCharsets.UTF_8));
    }
    //So the code creats a private helper method nextNonce that generates a fresh nonce for a single frame
    private byte[] nextNonce() {
        // The code line puts a byte array sized to NONCE_LENGTH
        byte[] nonce = new byte[NONCE_LENGTH];
        // The code populates nonce with cryptographically random bytes so each frame uses a unique nonce
        RANDOM.nextBytes(nonce);
        return nonce;
    }
    // The code puts writeEndOfStream to send a clean end of stream marker over DataOutputStream (out)
    public void writeEndOfStream(DataOutputStream out) throws IOException {
        // The code writes a 4-byte integer 0 length prefix to signal that no more frames will follow
        out.writeInt(0);
        // I used Flushes so the output stream is 0-length look out which is sent over the socket immediately
        out.flush();
    }
    // THe code puts the writeEncryptedFrame to validate, encrypt, frame, and the send a plaintext cut over (out)
    public void writeEncryptedFrame(DataOutputStream out, byte[] plaintext, int offset, int length)
            throws IOException {
        // The code checks for the length, which should be non negative and within  MAX_PLAINTEXT_FRAME which is 65,536 bytes
        if (length < 0 || length > MAX_PLAINTEXT_FRAME) {
            // The code will rejects out of range frame sizes before allocating or encrypting data
            throw new IllegalArgumentException("Plaintext frame length out of bounds: " + length);
        }
        // The code generates a fresh 12-byte nonce for this frame
        byte[] nonce = nextNonce();
        // the command begins a try block which handles crypto exceptions during AES-GCM encryption process
        try {
            // This obtains a Cipher instance configured for AES/GCM/NoPadding
            Cipher cipher = Cipher.getInstance(CIPHER_ALGO);
            // This code initializes the cipher for encryption with the instance key, 128-bit tag size, and  the nonce
            cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(TAG_LENGTH_BITS, nonce));
            // then the I encrypt lengths bytes of plaintext starting at offset (adding the 16byte GCM tag)
            byte[] ciphertext = cipher.doFinal(plaintext, offset, length);
            
            // This command helps compute the total wire frame length in a 12 byte nonce plus the ciphertext 
            int wireLen = NONCE_LENGTH + ciphertext.length;
            // The command writes the 4 byte frame length prefix to the stream
            out.writeInt(wireLen);
            // The command writes the 12 byte nonce to the stream
            out.write(nonce);
            // THe command writes the encrypted payload and authentication tag to the stream
            out.write(ciphertext);
            // The command uses flushes buffered bytes so the complete frame is transmitted promptly
            out.flush();
            //The code catches any GeneralSecurityException raised by Cipher
        } catch (GeneralSecurityException e) {
            // Then Wraps and rethrows the security failure as an IOException for caller stream handling
            throw new IOException("Encryption failure", e);
        }
    }
    
    // The code helps create a public method rreadAndDecryptFrame reading from DataInputStream and then throw a IOException on I/O when there is a crypto errors
    public byte[] readAndDecryptFrame(DataInputStream in) throws IOException {
        // This command helps read the 4 byte big endian frame length prefix from the stream
        int wireLen = in.readInt();
        // Then the command checks if wireLen is 0, which should indicate a clean end of stream marker from the peer
        if (wireLen == 0) {    
        // The program then returns null a tell the program to not send any more frames that are available on this direction of the stream
        if (wireLen == 0) {
            return null;
        }
        // The code makes sure that wireLen is at least nonce plus 16 byte GCM tag and no larger than MAX_WIRE_FRAME
        if (wireLen < NONCE_LENGTH + (TAG_LENGTH_BITS / 8) || wireLen > MAX_WIRE_FRAME) {
            // This code rejects any malformed or oversized lengths before allocating it to the buffers
            throw new IOException("Invalid encrypted frame length: " + wireLen);
        }
        // The code then allocates a byte array sized for the 12 byte GCM nonce
        byte[] nonce = new byte[NONCE_LENGTH];
        // The program is blocked until all NONCE_LENGTH bytes are read which throws EOFException if stream ends early
        in.readFully(nonce);
        
        // The code allocates a buffer for the remaining bytes which then encrypted data plus the 16 byte authentication tag
        byte[] ciphertext = new byte[wireLen - NONCE_LENGTH];
        // The program then adds the full ciphertext with tag payload from the input stream
        in.readFully(ciphertext);
        // The code then starts a try block for JCA cipher initialization, decryption, and GCM tag verification
        try {
            // this code sets a Cipher instance configured for AES
            Cipher cipher = Cipher.getInstance(CIPHER_ALGO);
            // Then the code initializes the cipher for decryption with the shared key, 128 bit tag length, and frame
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(TAG_LENGTH_BITS, nonce));
            // the program decrypts ciphertext and verifies the GCM tag then returns plaintext bytes if authentic
            return cipher.doFinal(ciphertext);
            //the command catches security and authentication failures with the help of AEADBadTagException on tampering or wrong key
        } catch (GeneralSecurityException e) {
            // the code puts the security failure in an IOException with a clear diagnostic message
            throw new IOException("GCM authentication/decryption failed (wrong key or tampered frame)", e);
        }
    }
}
