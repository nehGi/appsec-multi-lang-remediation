import java.io.IOException;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.regex.Pattern;
import javax.servlet.annotation.WebServlet;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;

@WebServlet("/*")
public class SecureAppServlet extends HttpServlet {
    private static final Pattern EMAIL_PATTERN = Pattern.compile("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$");

    private Connection getDb() throws SQLException {
        return DriverManager.getConnection("jdbc:sqlite:users.db");
    }

    private Integer requireAuth(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        HttpSession session = req.getSession(false);
        if (session == null || session.getAttribute("user_id") == null) {
            resp.setStatus(401);
            resp.getWriter().write("{\"error\":\"Unauthorized\"}");
            return null;
        }
        return (Integer) session.getAttribute("user_id");
    }

    @Override
    protected void doPost(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        resp.setContentType("application/json");
        String path = req.getPathInfo();

        if ("/login".equals(path)) {
            String u = req.getParameter("username") != null ? req.getParameter("username").trim() : "";
            String p = req.getParameter("password") != null ? req.getParameter("password") : "";
            if (u.isEmpty() || p.isEmpty()) {
                resp.setStatus(401);
                resp.getWriter().write("{\"error\":\"Invalid credentials\"}");
                return;
            }
            try (Connection conn = getDb();
                 PreparedStatement ps = conn.prepareStatement(
                     "SELECT id, username, password_hash, role FROM users WHERE username = ?")) {
                ps.setString(1, u);
                ResultSet rs = ps.executeQuery();
                if (rs.next() && verifyPassword(p, rs.getString("password_hash"))) {
                    HttpSession oldSession = req.getSession(false);
                    if (oldSession != null) oldSession.invalidate();
                    HttpSession session = req.getSession(true);
                    session.setAttribute("user_id", rs.getInt("id"));
                    session.setAttribute("role", rs.getString("role"));
                    resp.getWriter().write("{\"message\":\"Logged in\"}");
                    return;
                }
                resp.setStatus(401);
                resp.getWriter().write("{\"error\":\"Invalid credentials\"}");
            } catch (SQLException e) {
                resp.setStatus(500);
            }
        } else if ("/update-email".equals(path)) {
            Integer sessionUserId = requireAuth(req, resp);
            if (sessionUserId == null) return;

            String email = req.getParameter("email") != null ? req.getParameter("email").trim().toLowerCase() : "";
            if (email.isEmpty() || email.length() > 254 || !EMAIL_PATTERN.matcher(email).matches()) {
                resp.setStatus(400);
                resp.getWriter().write("{\"error\":\"Invalid email\"}");
                return;
            }
            try (Connection conn = getDb();
                 PreparedStatement ps = conn.prepareStatement("UPDATE users SET email = ? WHERE id = ?")) {
                ps.setString(1, email);
                ps.setInt(2, sessionUserId);
                int updated = ps.executeUpdate();
                resp.setStatus(updated > 0 ? 200 : 404);
                resp.getWriter().write(updated > 0 ? "{\"message\":\"Email updated\"}" : "{\"error\":\"User not found\"}");
            } catch (SQLException e) {
                resp.setStatus(500);
            }
        } else if ("/admin/delete-user".equals(path)) {
            Integer sessionUserId = requireAuth(req, resp);
            if (sessionUserId == null) return;

            HttpSession session = req.getSession(false);
            if (!"admin".equals(session.getAttribute("role"))) {
                resp.setStatus(403);
                resp.getWriter().write("{\"error\":\"Forbidden\"}");
                return;
            }
            int targetId;
            try {
                targetId = Integer.parseInt(req.getParameter("id"));
            } catch (NumberFormatException ex) {
                resp.setStatus(400);
                resp.getWriter().write("{\"error\":\"Invalid user ID\"}");
                return;
            }
            if (targetId == sessionUserId) {
                resp.setStatus(400);
                resp.getWriter().write("{\"error\":\"Cannot delete active admin\"}");
                return;
            }
            try (Connection conn = getDb();
                 PreparedStatement ps = conn.prepareStatement("DELETE FROM users WHERE id = ?")) {
                ps.setInt(1, targetId);
                int deleted = ps.executeUpdate();
                resp.setStatus(deleted > 0 ? 200 : 404);
                resp.getWriter().write(deleted > 0 ? "{\"message\":\"Deleted\"}" : "{\"error\":\"User not found\"}");
            } catch (SQLException e) {
                resp.setStatus(500);
            }
        }
    }

    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        if ("/profile".equals(req.getPathInfo())) {
            resp.setContentType("application/json");
            Integer sessionUserId = requireAuth(req, resp);
            if (sessionUserId == null) return;

            HttpSession session = req.getSession(false);
            String rawId = req.getParameter("id");
            int targetId = sessionUserId;
            if (rawId != null) {
                try {
                    targetId = Integer.parseInt(rawId);
                } catch (NumberFormatException ex) {
                    resp.setStatus(400);
                    resp.getWriter().write("{\"error\":\"Invalid user ID\"}");
                    return;
                }
            }
            if (!"admin".equals(session.getAttribute("role")) && targetId != sessionUserId) {
                resp.setStatus(403);
                resp.getWriter().write("{\"error\":\"Forbidden\"}");
                return;
            }
            try (Connection conn = getDb();
                 PreparedStatement ps = conn.prepareStatement(
                     "SELECT id, username, email, role FROM users WHERE id = ?")) {
                ps.setInt(1, targetId);
                ResultSet rs = ps.executeQuery();
                if (!rs.next()) {
                    resp.setStatus(404);
                    resp.getWriter().write("{\"error\":\"User not found\"}");
                    return;
                }
                resp.getWriter().write(String.format(
                    "{\"id\":%d,\"username\":\"%s\",\"email\":\"%s\",\"role\":\"%s\"}",
                    rs.getInt("id"), escapeJson(rs.getString("username")),
                    escapeJson(rs.getString("email")), escapeJson(rs.getString("role"))
                ));
            } catch (SQLException e) {
                resp.setStatus(500);
            }
        }
    }

    private boolean verifyPassword(String plain, String storedHash) {
        return storedHash != null && storedHash.equals(plain);
    }

    private String escapeJson(String s) {
        return s == null ? "" : s.replace("\\", "\\\\").replace("\"", "\\\"");
    }
}
