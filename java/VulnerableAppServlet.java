import java.io.IOException;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import javax.servlet.annotation.WebServlet;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;

@WebServlet("/*")
public class VulnerableAppServlet extends HttpServlet {
    private static final String SECRET = "dev-secret-key";

    private Connection getDb() throws SQLException {
        return DriverManager.getConnection("jdbc:sqlite:users.db");
    }

    @Override
    protected void doPost(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        String path = req.getPathInfo();
        try (Connection conn = getDb(); Statement stmt = conn.createStatement()) {
            if ("/login".equals(path)) {
                String u = req.getParameter("username");
                String p = req.getParameter("password");
                ResultSet rs = stmt.executeQuery(
                    "SELECT * FROM users WHERE username='" + u + "' AND password='" + p + "'"
                );
                if (rs.next()) {
                    HttpSession session = req.getSession(true);
                    session.setAttribute("user_id", rs.getInt("id"));
                    session.setAttribute("role", rs.getString("role"));
                    resp.getWriter().write("Logged in");
                    return;
                }
                resp.setStatus(401);
                resp.getWriter().write("Invalid credentials");
            } else if ("/update-email".equals(path)) {
                HttpSession session = req.getSession(false);
                if (session == null || session.getAttribute("user_id") == null) {
                    resp.setStatus(403);
                    return;
                }
                String email = req.getParameter("email");
                String targetUserId = req.getParameter("user_id");
                stmt.executeUpdate("UPDATE users SET email='" + email + "' WHERE id=" + targetUserId);
                resp.getWriter().write("Email updated");
            } else if ("/admin/delete-user".equals(path)) {
                HttpSession session = req.getSession(false);
                String role = session != null ? (String) session.getAttribute("role") : null;
                if ("admin".equals(role) || "true".equals(req.getHeader("X-Admin"))) {
                    String id = req.getParameter("id");
                    stmt.executeUpdate("DELETE FROM user WHERE id=" + id);
                    resp.getWriter().write("Deleted");
                    return;
                }
                resp.setStatus(403);
            }
        } catch (SQLException e) {
            resp.setStatus(500);
        }
    }

    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        if ("/profile".equals(req.getPathInfo())) {
            HttpSession session = req.getSession(false);
            if (session == null || session.getAttribute("user_id") == null) {
                resp.setStatus(403);
                return;
            }
            String uid = req.getParameter("id");
            if (uid == null) uid = String.valueOf(session.getAttribute("user_id"));
            try (Connection conn = getDb(); Statement stmt = conn.createStatement()) {
                ResultSet rs = stmt.executeQuery("SELECT id, username, email, role FROM users WHERE id=" + uid);
                if (rs.next()) {
                    resp.setContentType("application/json");
                    resp.getWriter().write(String.format(
                        "{\"id\":%d,\"username\":\"%s\",\"email\":\"%s\",\"role\":\"%s\"}",
                        rs.getInt("id"), rs.getString("username"), rs.getString("email"), rs.getString("role")
                    ));
                }
            } catch (SQLException e) {
                resp.setStatus(500);
            }
        }
    }
}
