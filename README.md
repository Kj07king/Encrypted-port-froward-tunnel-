To run this project you need at least JDK 21 or newer as the code uses virtual threads

Steps to run the code:
1. extract the code file form github
2. open the terminal and open the folder the files are on in the terminal
3. use this command so that the compiler complies all your Java files into runnable classes inside a folder called out: javac -d out *.java
4. then run this command to create tunnel.key: openssl rand -base64 32 > tunnel.key
5. Start the server:java -cp out Server
6. Start the client:java -cp out Client
7. Run this code so your browser can a request to the tunnel entry point: curl -H "Host: example.com" http://127.0.0.1:8080/
