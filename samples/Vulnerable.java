// Intentionally vulnerable sample code for demos and tests. Do NOT use in real projects.
import java.io.*;
import java.security.MessageDigest;
import java.sql.*;
import javax.crypto.Cipher;
import javax.servlet.http.*;

public class Vulnerable extends HttpServlet {
    private static final String DB_PASSWORD = "admin12345";

    public ResultSet findUser(Connection conn, String username) throws SQLException {
        Statement stmt = conn.createStatement();
        return stmt.executeQuery("SELECT * FROM users WHERE name = '" + username + "'"); // SQL injection
    }

    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
        response.getWriter().println("Hello " + request.getParameter("name")); // XSS
    }

    public void runCommand(String file) throws IOException {
        Runtime.getRuntime().exec("cat " + file); // command injection
    }

    public byte[] hash(String password) throws Exception {
        MessageDigest md = MessageDigest.getInstance("MD5"); // weak hash
        return md.digest(password.getBytes());
    }

    public Cipher cipher() throws Exception {
        return Cipher.getInstance("DES/ECB/PKCS5Padding"); // weak encryption
    }

    public Object load(InputStream in) throws Exception {
        try {
            return new ObjectInputStream(in).readObject(); // insecure deserialization
        } catch (Exception e) {
            e.printStackTrace();
        }
        return null;
    }
}
