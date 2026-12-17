import javax.crypto.SecretKey;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

// The code runs public class Server for the server side of the encrypted tunnel
public class Server{
  // the code creates volatile flag which is shared across threads to coordinate a clean shutdown when a signal arrives
    private static volatile boolean running = true;

    // This code in=s the entry point for Server where it breaks down the CLI options, loads the key, and runs the accept loop
    public static void main(String[] args) {
        // Then the code braks the  flag value arguments using the shared argument helper on Client
        Map<String, String> opts = Client.parseArgs(args);
        // The code prints help text and exits early if help` or `-h` was passed.
        if (opts.containsKey("help") || opts.containsKey("h")) {
            // The command helps show the CLI usage details to standard output.
            printUsage();
            return;
        }
      // The code read listen-port which is by default kept to 9000 and validates it as a TCP port number
        int listenPort = TunnelCliClient.parsePort(opts.getOrDefault("listen-port", "9000"), "--listen-port");
        // This code reads target-host which uses the example.com as default and trims surrounding whitespace
        String targetHost = opts.getOrDefault("target-host", "example.com").trim();
        // this code reads the target-port 80 which is the default and validates it as a TCP port number
        int targetPort = TunnelCliClient.parsePort(opts.getOrDefault("target-port", "80"), "--target-port");
        // THis eads key-file whichs default is the tunnel.key file and trims surrounding whitespace
        String keyPathStr = opts.getOrDefault("key-file", "tunnel.key").trim();

        // This code ensures the destination host string is non empty before starting the server
        if (targetHost.isEmpty()) {
            // This command prints an error and exits with status code 1
            fail("--target-host must not be empty");
        }
        // The command converts the key path string into a filesystem Path
        Path keyFile = Path.of(keyPathStr);
        // The code verifies that the key file exists as a regular file and can be read
        if (!Files.isRegularFile(keyFile) || !Files.isReadable(keyFile)) {
            // The commands exits with an error if the key file is missing or not readable
            fail("Key file is missing or not readable: " + keyFile.toAbsolutePath());
        }

        // The code contains the symmetric AES key loaded from keyFile
        SecretKey key;
        // The code attempts to load and validate the AES key from disk
        try {
            // The program breaks down the Base64 key bytes into a SecretKey
            key = CryptoTunnelCodec.loadKey(keyFile);
        // The command catches the input and output or key file errors during loading
        } catch (Exception e) {
            // The code reports the failure and exits with status code 1
            fail("Failed to load key from " + keyFile + ": " + e.getMessage());
            // The program satisfies the definite assignment analysis for key
            return;
        }

        // This code reference to the Thread-safe whihc holds the active ServerSocket so the shutdown hook can close it
        AtomicReference<ServerSocket> socketRef = new AtomicReference<>();
        // The code registers a JVM shutdown hook ( for example: Ctrl+C) to stop the loop and unblock accept()
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            // The code then signals loops and error handlers that shutdown has begun
            running = false;
            // then this code notifies the console that shutdown is in progress
            System.out.println("\nShutting down TunnelCliServer...");
            // this code retrieves the active ServerSocket if it is bound
            ServerSocket ss = socketRef.get();
            // This command Closes the listening socket if still open so accept() throws SocketException
            if (ss != null && !ss.isClosed()) {
                // The code attempts to close `ss` cleanly
                try {
                    // the code closes the server socket
                    ss.close();
                  // the command ignores close errors during the teardown
                } catch (IOException ignored) {
                }
            }
        }));
}
