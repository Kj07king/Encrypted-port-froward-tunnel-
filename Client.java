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
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

// The code creates the public class Client for the client side of the encrypted tunnel
public class Client {
  // The command volatile shutdown flag shared across threads so a shutdown hook immediately stops the loops
    private static volatile boolean running = true;

    // This code is the entry point for Clientas it break downs the CLI flags, loads the AES key, and accepts local connection.
    public static void main(String[] args) {
        // Then this code breaks parses the  command line options flag value into a lookup map
        Map<String, String> opts = parseArgs(args);
        // This code prints help text and exits early if --help or -h was given 
        if (opts.containsKey("help") || opts.containsKey("h")) {
            // This code show the usage details 
            printUsage();
            return;
        }

        // The code reads --listen-port which from default listens to port 8080 and checks it as a TCP port number
        int listenPort = parsePort(opts.getOrDefault("listen-port", "8080"), "--listen-port");
        // This code reads --server-host which has a  default IP 127.0.0.1 and trims surrounding whitespace
        String serverHost = opts.getOrDefault("server-host", "127.0.0.1").trim();
        // This code reads --server-port which has a default port 9000 and checks it as a TCP port number
        int serverPort = parsePort(opts.getOrDefault("server-port", "9000"), "--server-port");
        // This code reads --key-file which is by default tunnel.key file  and trims surrounding whitespace
        String keyPathStr = opts.getOrDefault("key-file", "tunnel.key").trim();

        // The code ensures the tunnel server host string is non empty before binding the local port
        if (serverHost.isEmpty()) {
            // The code prints an error message and terminates with exit code 1
            fail("--server-host must not be empty");
        }
        // The command converts the key file path string into a Path
        Path keyFile = Path.of(keyPathStr);
        // The code verifies that the key file exists as a regular file and is readable
        if (!Files.isRegularFile(keyFile) || !Files.isReadable(keyFile)) {
            // The command exits with an error if the key file cannot be read
            fail("Key file is missing or not readable: " + keyFile.toAbsolutePath());
        }

        // THe code contains the symmetric AES key loaded from keyFile
        SecretKey key;
        // The command loads and checks the AES key from disk
        try {
            // The code breaks down the Base64 key file into a SecretKey
            key = CryptoTunnelCodec.loadKey(keyFile);
        // The command catches file Input and output and  key format ot length errors
        } catch (Exception e) {
            // The code reports the error and exits with status code 1
            fail("Failed to load key from " + keyFile + ": " + e.getMessage());
            // THe coce satisfies definite assignment checks for key
            return;
        }

        // The code create a atomic reference holding the active local ServerSocket so the shutdown hook can close it
        AtomicReference<ServerSocket> socketRef = new AtomicReference<>();
        // The code registers a JVM shutdown hook to mark shutdown and close the listening socket on exit
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            // The code signals worker threads and error handlers that shutdown has started
            running = false;
            // THe code logs shutdown notice to standard output
            System.out.println("\nShutting down TunnelCliClient...");
            // The command fetches the bound ServerSocket if present
            ServerSocket ss = socketRef.get();
            // The code closes the server socket if still open to unblock accept()
            if (ss != null && !ss.isClosed()) {
                // The code attempts to close ss cleanly
                try {
                    // The code closes the local listening socket
                    ss.close();
                // THis command ignores socket close exceptions during teardown
                } catch (IOException ignored) {
                }
            }
        }));
}
