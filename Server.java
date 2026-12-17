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
            System.out.println("\nShutting down Server...");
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

      // The code binds a ServerSocket on listenPort using try with resources for automatic cleanup
        try (ServerSocket tunnelServer = new ServerSocket(listenPort)) {
            // The code stores the bound socket so the shutdown hook can close it later
            socketRef.set(tunnelServer);
            // this code helps log the active listening port, forwarding target, and key file path
            System.out.println("Server listening on port " + listenPort
                    + " -> target " + targetHost + ":" + targetPort + " (key: " + keyFile + ")");

            // The command loops accepted incoming tunnel client connections until running becomes false
            while (running) {
                // The code manages a single accept() call and dispatches the client session
                try {
                    // this code is blocked until a tunnel client connects.
                    Socket clientSocket = tunnelServer.accept();
                    // then spawns a virtual thread per connection to relay traffic in handleTunnel
                    Thread.ofVirtual().start(() -> handleTunnel(clientSocket, targetHost, targetPort, key));
                // this code catches the SocketException, which includs when Server.close runs on shutdown
                } catch (SocketException e) {
                    // This code exits the accept loop cleanly if shutting down or socket is closed
                    if (!running || tunnelServer.isClosed()) {
                        break;
                    }
                    // This command logs unexpected socket accept errors while still running
                    System.err.println("Accept error: " + e.getMessage());
                }
            }
        // the code catches listening input and output failures on listenPort
        } catch (IOException e) {
            // The command prints an error and exits with status code 1
            fail("Cannot bind tunnel port " + listenPort + ": " + e.getMessage());
        }

        // the code prints a final confirmation message once the server exits its main loop
        System.out.println("Server stopped cleanly.");
    }

    // the command decrypts frames from a connected tunnel client to the target servic and vice versa
    private static void handleTunnel(Socket clientSocket, String targetHost, int targetPort, SecretKey key) {
        // This code is dedicated codec instance for decrypting frames coming from the tunnel client
        CryptoTunnelCodec rxCodec = new CryptoTunnelCodec(key);
        // This code is dedicated codec instance for encrypting frames going back to the tunnel client
        CryptoTunnelCodec txCodec = new CryptoTunnelCodec(key);

        // the code opens the target TCP connection and ensures both clientSocket and targetSocket are close
        try (clientSocket; Socket targetSocket = new Socket(targetHost, targetPort)) {
            // The code encrypted input stream from the tunnel client
            DataInputStream tunnelIn = new DataInputStream(clientSocket.getInputStream());
            // This code encrypts the output stream back to the tunnel client
            DataOutputStream tunnelOut = new DataOutputStream(clientSocket.getOutputStream());
            // the code uses plaintext input stream coming from the destination service
            InputStream targetIn = targetSocket.getInputStream();
            // this code does the same thing but for the output stream this time 
            OutputStream targetOut = targetSocket.getOutputStream();

            // The code forwards the virtual thread to the decrypted tunnel frames from client to target service
            Thread clientToTarget = Thread.ofVirtual().start(() -> {
                // The code reads and decrypts frames until end of stream  error
                try {
                    // The code contains the decrypted plaintext bytes for one frame
                    byte[] plain;
                    // The code Loops while readAndDecryptFrame returns a non null decrypted frame
                    while ((plain = rxCodec.readAndDecryptFrame(tunnelIn)) != null) {
                        // The command writes decrypted plaintext bytes to the target socket
                        targetOut.write(plain);
                        // This commmand flushes buffered plaintext to the target service 
                        targetOut.flush();
                    }
                    // The code half closes the outbound side to the target once the client finishes sending
                    targetSocket.shutdownOutput();
                // The code handles abrupt connection termination while reading from tunnelIn
                } catch (EOFException e) {
                    // The code shuts down target output cleanly when the client disconnects mid stream
                    try {
                        // The code again half closes the socket output stream to the target
                        targetSocket.shutdownOutput();
                    // The code ignores secondary socket errors during cleanup
                    } catch (IOException ignored) {
                    }
                //The command handles stream, framing, AES-GCM authentication and decryption errors
                } catch (IOException e) {
                    // the code logs relay errors unless the server is shutting down
                    if (running) {
                        System.err.println("Client->Target relay error: " + e.getMessage());
                    }
                }
            });
          // The code uses a virtual thread reading plaintext from target service to encrypting & framing to client
            Thread targetToClient = Thread.ofVirtual().start(() -> {
                // The command uses a reusable 16 KiB read buffer for target service responses
                byte[] buf = new byte[16384];
                // This code uses a read from targetIn and writes encrypted frames to tunnelOut
                try {
                    // The the code uses the number of bytes read in the current read and call -1 means EOF
                    int n;
                    // The command uses the loop while so bytes are available from the target service
                    while ((n = targetIn.read(buf)) != -1) {
                        // The code encrypts and sends a frame if at least one byte was read
                        if (n > 0) {
                            // Then the code encrypts buf and writes a length-prefixed frame to tunnelOut
                            txCodec.writeEncryptedFrame(tunnelOut, buf, 0, n);
                        }
                    }
                    // The code sends a zero length end of stream frame after the target closes its output
                    txCodec.writeEndOfStream(tunnelOut);
                // The code handles input and ouput errors while reading from the target or writing to the tunnel
                } catch (IOException e) {
                    // The code logs relay errors unless the server is shutting down
                    if (running) {
                        System.err.println("Target->Client relay error: " + e.getMessage());
                    }
                }
            });

            // The code waits for the client to target forwarding thread to finish
            clientToTarget.join();
            // The command waits for the target to client forwarding thread to finish before closing sockets
            targetToClient.join();
        // The command catches failures connecting to targetHost:targetPort or closing session sockets
        } catch (IOException e) {
            // the code logs the target connection failures unless it shuts down
            if (running) {
                System.err.println("Cannot connect to target " + targetHost + ":" + targetPort
                        + " (" + e.getMessage() + ")");
            }
        // the command restores the interrupt flag if thread joining is interrupted
        } catch (InterruptedException e) {
            // The code marks the current thread as interrupted
            Thread.currentThread().interrupt();
        }
    }

    // The code prints an error message to System.err and exits the process with code 1
    private static void fail(String message) {
        // the code then formats the error message to standard error
        System.err.println("Error: " + message);
        // The code terminates the JVM with non zero exit status  1
        System.exit(1);
    }

    // The command prints command line usage instructions and default flag values
    private static void printUsage() {
        //The code is used to help format output text to standard output
        System.out.println("""
                Usage: java TunnelCliServer [options]
                  --listen-port <port>   Tunnel port to listen on (default: 9000)
                  --target-host <host>   Destination host to forward to (default: example.com)
                  --target-port <port>   Destination TCP port (default: 80)
                  --key-file <path>      Path to AES key file (default: tunnel.key)
                  --help                 Show this help message
                """);
    }
}
