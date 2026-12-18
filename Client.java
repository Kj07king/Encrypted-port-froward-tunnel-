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
        // The code opens the ServerSocket on listenPort inside try with resources for automatic cleanup
        try (ServerSocket localServer = new ServerSocket(listenPort)) {
            // The code saves the bound ServerSocket so the shutdown hook can close it
            socketRef.set(localServer);
            // The code logs the local listener address, tunnel server destination, and key file
            System.out.println("TunnelCliClient listening on 127.0.0.1:" + listenPort
                    + " -> " + serverHost + ":" + serverPort + " (key: " + keyFile + ")");

            // The command loops accepting local client connections while running is true
            while (running) {
                // The code accepts one connection and hands it off to a virtual thread
                try {
                    // This code blocks until a local client such as curl connects
                    Socket localSocket = localServer.accept();
                    // the code starts a virtual thread to relay traffic for this connection in handleConnection
                    Thread.ofVirtual().start(() -> handleConnection(localSocket, serverHost, serverPort, key));
                // The code catches SocketException, including when localServer.close() runs during shutdown
                } catch (SocketException e) {
                    // The code breaks cleanly out of the accept loop if shutting down or socket is closed
                    if (!running || localServer.isClosed()) {
                        break;
                    }
                    // The code logs unexpected accept errors while still running
                    System.err.println("Accept error: " + e.getMessage());
                }
            }
        // The command catches failures binding or listening on listenPort
        } catch (IOException e) {
            // the code prints an error and exits with status code 1
            fail("Cannot bind local port " + listenPort + ": " + e.getMessage());
        }

        // The code confirms clean shutdown after exiting the accept loop
        System.out.println("TunnelCliClient stopped cleanly.");
    }

    // The command relays plaintext from a local client into encrypted tunnel frames and decrypted responses back
    private static void handleConnection(Socket localSocket, String serverHost, int serverPort, SecretKey key) {
        // the code uses the codec instance used to encrypt outgoing upstream frames toward the tunnel server
        CryptoTunnelCodec txCodec = new CryptoTunnelCodec(key);
        //The code uses codec instance this time to decrypt incoming downstream frames from the tunnel server
        CryptoTunnelCodec rxCodec = new CryptoTunnelCodec(key);

        // The code connects to the tunnel server and ensures both localSocket and serverSocket close
        try (localSocket; Socket serverSocket = new Socket(serverHost, serverPort)) {
            // The command plaintext input stream from the local application
            InputStream localIn = localSocket.getInputStream();
            // The code plaintext output stream back to the local application
            OutputStream localOut = localSocket.getOutputStream();
            // The code encrypts output stream going to the tunnel server
            DataOutputStream tunnelOut = new DataOutputStream(serverSocket.getOutputStream());
            // The command encrypts input stream coming from the tunnel server
            DataInputStream tunnelIn = new DataInputStream(serverSocket.getInputStream());

            // the code uses a  virtual thread forwarding plaintext local bytes to encrypt frames to tunnel server
            Thread upstream = Thread.ofVirtual().start(() -> {
                // this code reusable 16 KiB buffer for reading local client data
                byte[] buf = new byte[16384];
                // The code reads local data, encrypts frames, and writes a clean end of stream marker on EOF
                try {
                    // The code uses number of bytes read from localIn 
                    int n;
                    // The code uses while loop so bytes can be read from the local socket
                    while ((n = localIn.read(buf)) != -1) {
                        // The code encrypts and sends a frame when bytes were read
                        if (n > 0) {
                            // the code Encrypts buf and writes a length prefixed frame to tunnelOut 
                            txCodec.writeEncryptedFrame(tunnelOut, buf, 0, n);
                        }
                    }
                    // This code sends a zero length end of stream frame once the local client finishes sending 
                    txCodec.writeEndOfStream(tunnelOut);
                // Teh code handles Input and output errors during local reads or tunnel writes
                } catch (IOException e) {
                    // The code logs upstream relay errors unless shutting down
                    if (running) {
                        System.err.println("Upstream relay error: " + e.getMessage());
                    }
                }
            });
            // THe codeuses the virtual thread reading encrypted frames from tunnel server to decrypted bytes to local client
            Thread downstream = Thread.ofVirtual().start(() -> {
                // The code reads and decrypts frames until end of stream error
              try {
                    // The code decrypted plaintext bytes for a single received frame
                    byte[] plain;
                    // This code uses the loop while to yields decrypted frames for readAndDecryptFrame 
                    while ((plain = rxCodec.readAndDecryptFrame(tunnelIn)) != null) {
                        // The code writes decrypted bytes back to the local client socket
                        localOut.write(plain);
                        //The command flushes local output so responses arrive without delay
                        localOut.flush();
                    }
                    // The code half closes the outbound socket to the local client once downstream finishes
                    localSocket.shutdownOutput();
                // this code handles sudden EOF while reading frames from tunnelIn
                } catch (EOFException e) {
                    // this code shuts down output toward the local client on unexpected stream end
                    try {
                        // The code half closes localSocket output
                        localSocket.shutdownOutput();
                    // the code ignores secondary errors during socket half-close
                    } catch (IOException ignored) {
                    }
                // the command handles stream, framing, or AES-GCM authentication and decryption errors
                } catch (IOException e) {
                    // this code logs downstream relay errors unless shutting down
                    if (running) {
                        System.err.println("Downstream relay error: " + e.getMessage());
                    }
                }
            });

            // this code waits for the upstream relay thread to complete
            upstream.join();
            // the code waits for the downstream relay thread to complete before closing sockets
            downstream.join();
        // this code catches failures connecting to the tunnel server or closing sockets
        } catch (IOException e) {
            // this code logs connection failures unless shutting down
            if (running) {
                System.err.println("Cannot connect to tunnel server " + serverHost + ":" + serverPort
                        + " (" + e.getMessage() + ")");
            }
        // the command restores thread interrupt status if joining is interrupted
        } catch (InterruptedException e) {
            // the code marks the current thread as interrupted
            Thread.currentThread().interrupt();
        }
    }
  // The code parses --name value, --name=value, and boolean --flag arguments into a map
    static Map<String, String> parseArgs(String[] args) {
        // The code creates a map storing parsed option means and their values
        Map<String, String> map = new HashMap<>();
        // the command iterates through all CLI arguments in order
        for (int i = 0; i < args.length; i++) {
            // The command uses current argument token being inspected
            String arg = args[i];
            // The code malformed arguments that do not start with `--`
            if (!arg.startsWith("--")) {
                // The code prints an error and exits with code 1
                fail("Unexpected argument: " + arg + " (use --help for usage)");
            }
            // The command trips the leading prefix from the argument
            String body = arg.substring(2);
            // the code checks whether the argument uses --key=value syntax
            int eq = body.indexOf('=');
            // the code handles --key=value by splitting at the first =
            if (eq >= 0) {
                // the code stores the option name and value after `=`
                map.put(body.substring(0, eq), body.substring(eq + 1));
            // teh code handles --key value when the next token exists and is not another --flag
            } else if (i + 1 < args.length && !args[i + 1].startsWith("--")) {
                // the code dvances `i` and stores the next token as the flag's value
                map.put(body, args[++i]);
            // the code treats standalone --flag tokens such as --help as true`
            } else {
                // the code stores true for flag-only arguments
                map.put(body, "true");
            }
        }
        // the command returns the populated options map
        return map;
    }

    // the code parses and validates a TCP port string for a given CLI flag
    static int parsePort(String raw, String flagName) {
        // The code parses and range checks the port number
        try {
            // The code trims whitespace and converts the string to an int
            int port = Integer.parseInt(raw.trim());
            // The code ensures the port is within the valid TCP port range 1 to 65535
            if (port < 1 || port > 65535) {
                // The code reports out of range port and exits with code 1
                fail(flagName + " must be between 1 and 65535, got " + port);
            }
            // the command returns the validated port number
            return port;
        // the code catches non integer port strings
        } catch (NumberFormatException e) {
            // the commad reports invalid integer syntax and exits with code 1
            fail("Invalid integer for " + flagName + ": " + raw);
            // this code is unreachable and  return the required compiler because fail calls System.exit(1)
            return -1;
        }
    }
  //  the code prints an error message to System.err and exits the JVM with exit status 1
    private static void fail(String message) {
        // THE code writes the error text to standard error
        System.err.println("Error: " + message);
        // the command stops the process with exit code 1
        System.exit(1);
    }

    // The code prints CLI usage instructions and default values for TunnelCliClient
    private static void printUsage() {
        //The code uses outputs format to give a standrd output 
        System.out.println("""
                Usage: java TunnelCliClient [options]
                  --listen-port <port>   Local TCP port to listen on (default: 8080)
                  --server-host <host>   Tunnel server host (default: 127.0.0.1)
                  --server-port <port>   Tunnel server TCP port (default: 9000)
                  --key-file <path>      Path to AES key file (default: tunnel.key)
                  --help                 Show this help message
                """);
    }
}
