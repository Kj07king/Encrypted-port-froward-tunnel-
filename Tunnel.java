import javax.crypto.Cipher;
import javax.crypto.Securetkey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOEeception;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Base64;

// I create a public class named Tunnel_Code that cannot be extended because I used final.The code acts as the core crypotgraphics part which is shared boht by the client file and server file
public final class Tunnel_code {
    // The code specifies the AES in Counter Mode with no padding by using `AES/GCM/NoPadding`, which provides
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
    private final Secret_key key;
    // Here i created a constructor that receives a SecretKey which is loaded from tunnel.key and stores it in this.key
    public Tunnel_code(Secret_key key) {
        // this code allocates the Secret_key parameter to the field this.key
        this.key = key;
    }


//The code loads a base64-encoded 16/32-byte key string and declares a public static method `load_key` taking a filesystem Path and throwing IOException on read errors
     public static Secret_key load_key(Path keyPath) throws IOException {
        // This line reads all bytes from keyPath into a byte[] array called raw
        byte[] raw = Files.readAllBytes(keyPath);
        // The code checks if the file itself is already a raw 16-byte (AES-128) or 32-byte (AES-256) key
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
         // The code wraps the valid decoded 16- or 32-byte key in an AES SecretKeySpec  and returns it
        return new SecretKeySpec(decoded, "AES");
        
    }
}
