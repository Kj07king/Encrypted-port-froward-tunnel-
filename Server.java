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
}
