package educampus;
import jakarta.servlet.*;
import jakarta.servlet.annotation.*;
import jakarta.servlet.http.*;
import java.io.*;
import java.nio.file.*;
import java.sql.*;
import java.util.*;
import java.security.*;
@WebServlet(urlPatterns = {
    "/portal",
    "/login",
    "/dashboard",
    "/forum",
    "/forum/post",
    "/student/assignment/upload",
    "/demo-public/sample.txt",
    "/demo-private/sample.txt",
    "/my-grades",
    "/analytics/grades",
    "/audit",
    "/api/grades/update",
        "/switch-mode",
    "/logout"
})
@MultipartConfig(
    maxFileSize = 2097152,
    maxRequestSize = 2097152
)
public class PortalServlet extends HttpServlet {
    // HTML output encoding
    static String h(String s) {
        return s == null ? "" : s
            .replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace("\"", "&quot;")
            .replace("'", "&#39;");
    }
    // Generate CSRF token
    static String token() {
        return UUID.randomUUID().toString()
            + UUID.randomUUID();
    }
    // Retrieve request parameter
    static String val(HttpServletRequest r, String k) {
        return Objects.toString(r.getParameter(k), "");
    }
    // Generate HTML input
    static String input(String label, String name, String value) {
        return "<label>" + label
            + "<input name='" + name
            + "' value='" + h(value) + "'></label>";
    }
    // Generate HTML form with CSRF token
    static String form(String action, String csrf, String body) {
        return "<form method='post' action='" + action + "'>"
            + "<input type='hidden' name='csrf' value='" + csrf + "'>"
            + body + "</form>";
    }
    static String link(String base, String path, String label) {
        return "<a href='" + base + path + "'>"
            + label + "</a>";
    }
 // Generate dashboard quick access card
    static String card(String base, String path, String label) {
        String icon = "📄";
        if (label.equalsIgnoreCase("Discussion forum")) {
            icon = "💬";
        } else if (label.equalsIgnoreCase("Assignments")) {
            icon = "📋";
        } else if (label.equalsIgnoreCase("My grades")) {
            icon = "🎓";
        }
        return "<div class='panel quick-card'>"
            + "<div class='quick-icon'>"
            + icon
            + "</div>"
            + "<h2>" + h(label) + "</h2>"
            + "<a class='quick-button' href='"
            + h(base + path) + "'>"
            + "Open →"
            + "</a>"
            + "</div>";
    }
    // Separate storage for both security modes
    static Path root(boolean safe) throws IOException {
        return Files.createDirectories(
            Path.of(
                System.getProperty("java.io.tmpdir"),
                "educampus-java",
                safe ? "secure" : "vulnerable"
            )
        );
    }
    // Encode special characters for secure audit logs
    static String json(String s) {
        return "\"" + Objects.toString(s, "")
            .replace("\\", "\\\\")
            .replace("\"", "\\\"")
            .replace("\r", "\\r")
            .replace("\n", "\\n")
            .replace("\t", "\\t")
            .replaceAll(
                "[\\x00-\\x08\\x0B\\x0C\\x0E-\\x1F]", "?"
            ) + "\"";
    }
    // FLAW 4: Log forging demonstration
    static synchronized void audit(
        boolean safe,
        String event,
        String detail
    ) throws IOException {
        String content;
        if (safe) {
            content = "{\"time\":" + System.currentTimeMillis()
                + ",\"event\":" + json(event)
                + ",\"detail\":" + json(detail) + "}\n";
        } else {
            content = event + ": " + detail + "\n";
        }
        Files.writeString(
            root(safe).resolve("audit.log"),
            content,
            StandardOpenOption.CREATE,
            StandardOpenOption.APPEND
        );
    }
    // Audit page filter option (presentation only)
    static String auditOption(String value, String label, String selected) {
        return "<option value='" + h(value) + "'" + (value.equals(selected) ? " selected" : "") + ">" + h(label) + "</option>";
    }
    private static String renderAuditPage(HttpServletRequest r, boolean safe, String base) throws IOException {
        Path log = root(safe).resolve("audit.log");
        String records = Files.exists(log) ? Files.readString(log) : "";
        String filter = val(r, "event");
        String search = val(r, "search");
        StringBuilder auditRows = new StringBuilder();
        int total = 0, success = 0, failed = 0, shown = 0;
        for (String line : records.split("\\r?\\n")) {
            if (line.isBlank()) continue;
            total++;
            String event = "Unclassified", detail = line, time = "—";
            if (safe) {
                // Read the exact JSON format produced by audit(); retain escaped details.
                java.util.regex.Matcher m = java.util.regex.Pattern.compile(
                    "^\\{\"time\":(\\d+),\"event\":\"([a-z_]+)\",\"detail\":\"(.*)\"\\}$"
                ).matcher(line);
                if (m.matches()) {
                    time = new java.text.SimpleDateFormat("dd/MM/yyyy HH:mm:ss")
                        .format(new java.util.Date(Long.parseLong(m.group(1))));
                    event = m.group(2);
                    detail = m.group(3);
                }
            } else {
                int colon = line.indexOf(": ");
                if (colon > 0) {
                    event = line.substring(0, colon);
                    detail = line.substring(colon + 2);
                }
            }
            String status = "Recorded", tone = "neutral";
            if (event.equals("grade_update_success") || event.equals("login")) {
                success++; status = "Success"; tone = "ok";
            } else if (event.equals("validation_error")) {
                failed++; status = "Failed"; tone = "bad";
            } else if (event.equals("Unclassified")) {
                status = "Unclassified";
            }
            if (!filter.isEmpty() && !filter.equals(status)) continue;
            if (!line.toLowerCase(Locale.ROOT).contains(search.toLowerCase(Locale.ROOT))) continue;
            shown++;
            auditRows.append("<tr><td>").append(h(time)).append("</td><td>")
                .append(h(event.replace('_', ' '))).append("</td><td class='audit-detail'>")
                .append(h(detail)).append("</td><td><span class='audit-status ")
                .append(tone).append("'>").append(status).append("</span></td></tr>");
        }
        if (shown == 0) auditRows.append("<tr><td colspan='4'>No matching records.</td></tr>");
        return "<h1>Audit logs</h1>"
            + "<div class='audit-info " + (safe ? "audit-safe" : "audit-vulnerable") + "'>"
            + "<h2>" + (safe ? "Secure audit logging" : "Vulnerable audit logging") + "</h2>"
            + "<p>" + (safe ? "Structured records with escaped control characters." : "Unsanitized records; additional lines may appear as separate entries.") + "</p></div>"
            + "<div class='audit-stats'><div>Log lines<strong>" + total + "</strong></div>"
            + "<div>Success-labelled<strong>" + success + "</strong></div>"
            + "<div>Failed-labelled<strong>" + failed + "</strong></div></div>"
            + "<section class='panel audit-panel'><div class='audit-header'><h2>Activity history</h2>"
            + "<a class='audit-refresh' href='" + base + "/audit'>Refresh logs</a></div>"
            + "<form class='audit-filter' method='get' action='" + base + "/audit'>"
            + "<input name='search' aria-label='Search logs' placeholder='Search activity...' value='" + h(search) + "'>"
            + "<select name='event' aria-label='Filter status'>"
            + auditOption("", "All events", filter) + auditOption("Success", "Success", filter)
            + auditOption("Failed", "Failed", filter) + auditOption("Recorded", "Recorded", filter)
            + auditOption("Unclassified", "Unclassified", filter) + "</select><button>Filter</button></form>"
            + "<p class='audit-hint'>" + shown + " matching lines. Labels are inferred from log text, not verified events. "
            + (safe ? "" : "Original vulnerable logs have no timestamps.") + "</p>"
            + "<div class='audit-table-wrap'><table class='audit-table'><thead><tr><th>Time</th><th>Activity</th><th>Details</th><th>Status</th></tr></thead><tbody>"
            + auditRows + "</tbody></table></div></section>"
            + "<details class='panel audit-raw'><summary>Raw audit logs</summary>"
            + "<p class='audit-hint'>Original records for Log Forging testing (all lines).</p>"
            + "<div class='audit-content'><pre>" + h(records.isEmpty() ? "No activity recorded." : records) + "</pre></div></details>";
    }
    // Execute INSERT or UPDATE using PreparedStatement
    static void execute(
        Connection c,
        String sql,
        Object... args
    ) throws SQLException {
        try (PreparedStatement p = c.prepareStatement(sql)) {
            for (int i = 0; i < args.length; i++) {
                p.setObject(i + 1, args[i]);
            }
            p.executeUpdate();
        }
    }
    // Retrieve database records
    static List<String[]> query(
        Connection c,
        String sql,
        Object... args
    ) throws SQLException {
        List<String[]> out = new ArrayList<>();
        try (PreparedStatement p = c.prepareStatement(sql)) {
            for (int i = 0; i < args.length; i++) {
                p.setObject(i + 1, args[i]);
            }
            try (ResultSet r = p.executeQuery()) {
                while (r.next()) {
                    String[] row = new String[
                        r.getMetaData().getColumnCount()
                    ];
                    for (int i = 0; i < row.length; i++) {
                        row[i] = r.getString(i + 1);
                    }
                    out.add(row);
                }
            }
        }
        return out;
    }
    // Generate HTML table
    static String table(
        String[] headings,
        List<String[]> rows
    ) {
        StringBuilder b = new StringBuilder(
            "<section class='panel table-scroll'><table><thead><tr>"
        );
        for (String x : headings) {
            b.append("<th>")
                .append(h(x))
                .append("</th>");
        }
        b.append("</tr></thead><tbody>");
        if (rows.isEmpty()) b.append("<tr><td class='empty' colspan='").append(headings.length).append("'>No records found.</td></tr>");
        for (String[] row : rows) {
            b.append("<tr>");
            for (String x : row) {
                b.append("<td>")
                    .append(h(x))
                    .append("</td>");
            }
            b.append("</tr>");
        }
        return b + "</tbody></table></section>";
    }
    @Override
    protected void service(
        HttpServletRequest r,
        HttpServletResponse res
    ) throws IOException {
        r.setCharacterEncoding("UTF-8");
        res.setContentType("text/html;charset=UTF-8");
        res.setHeader("Cache-Control", "no-store");
        res.setHeader(
            "X-Content-Type-Options",
            "nosniff"
        );
        res.setHeader(
            "Content-Security-Policy",
            "default-src 'self'; object-src 'none'; "
            + "frame-ancestors 'none'; base-uri 'self'"
        );
        String base = r.getContextPath();
        String path = r.getServletPath();
        boolean post = r.getMethod().equals("POST");
        // FLAW 3: Fixed synthetic HTTP demonstration; never serves uploaded files.
        if (path.equals("/demo-public/sample.txt") || path.equals("/demo-private/sample.txt")) {
            if (!r.getMethod().equals("GET") && !r.getMethod().equals("HEAD")) {
                res.sendError(405);
                return;
            }
            if (path.equals("/demo-private/sample.txt")) {
                res.sendError(404);
                return;
            }
            res.setContentType("text/plain;charset=UTF-8");
            if (r.getMethod().equals("GET")) {
                res.getWriter().println("EduCampus public access demonstration. Synthetic sample only; no student data.");
            }
            return;
        }

     // ========================================
     // FLAW 2: SESSION TIMEOUT NOTIFICATION
     // ========================================
     // Check whether the previous session has expired
     if (r.getRequestedSessionId() != null
             && !r.isRequestedSessionIdValid()
             && !path.equals("/login")) {
         // Redirect directly to login page
         res.sendRedirect(base + "/login?timeout=true");
         return;
     }
     // Create or retrieve session
     HttpSession s = r.getSession(true);
        String mode = Objects.toString(
            s.getAttribute("mode"), "secure"
        );
        boolean safe = mode.equals("secure");
        if (s.getAttribute("csrf") == null) {
            s.setAttribute("csrf", token());
        }
        String csrf = (String) s.getAttribute("csrf");
        // User ID is used for database ownership
        String user = (String) s.getAttribute("username");
        String role = (String) s.getAttribute("role");
        // Actual name is used for website display
        String displayName = Objects.toString(
            s.getAttribute("displayName"), user
        );
        String body = "";
        String message = "";
        try {
            // CSRF validation
            if (
                post
                && (safe || path.equals("/switch-mode"))
                && !MessageDigest.isEqual(
                    csrf.getBytes(
                        java.nio.charset.StandardCharsets.UTF_8
                    ),
                    val(r, "csrf").getBytes(
                        java.nio.charset.StandardCharsets.UTF_8
                    )
                )
            ) {
                throw new IllegalArgumentException(
                    "Invalid CSRF token."
                );
            }
            // ========================================
            // SWITCH SECURITY MODE
            // ========================================
            if (path.equals("/switch-mode") && post) {
                String target = val(r, "mode");
                if (!Set.of(
                    "secure", "vulnerable"
                ).contains(target)) {
                    throw new IllegalArgumentException(
                        "Invalid mode."
                    );
                }
                s.invalidate();
                s = r.getSession(true);
                s.setAttribute("mode", target);
                s.setMaxInactiveInterval(
                    target.equals("secure") ? 60 : -1
                );
                res.sendRedirect(base + "/login");
                return;
            }
            // ========================================
            // LOGOUT
            // ========================================
            if (path.equals("/logout") && post) {
                s.invalidate();
                s = r.getSession(true);
                // Maintain selected security mode
                s.setAttribute("mode", mode);
                s.setMaxInactiveInterval(
                    safe ? 60 : -1
                );
                res.sendRedirect(base + "/login");
                return;
            }
            // Prevent unauthenticated access
            if (user == null && !path.equals("/login")) {
                res.sendRedirect(base + "/login");
                return;
            }
            // ========================================
            // LOGIN USING STUDENT ID OR STAFF ID
            // ========================================
            if (path.equals("/login")) {
                // Display session timeout notification
                if (!post && "true".equals(r.getParameter("timeout"))) {
                    message = "Session Timeout: Your session has expired "
                            + "due to inactivity. Please log in again.";
                }
                if (post) {
                    try (
                        Connection c =
                            DBConnector.getConnection(safe)
                    ) {
                        String userId = val(r, "user_id")
                            .trim()
                            .toUpperCase(Locale.ROOT);
                        List<String[]> rows = query(
                            c,
                            "SELECT user_id,password,role,name "
                            + "FROM users WHERE user_id=? "
                            + "AND role IN ('Student','Lecturer')",
                            userId
                        );
                        if (
                            !rows.isEmpty()
                            && PasswordUtil.verifyPassword(
                                val(r, "password"),
                                rows.get(0)[1]
                            )
                        ) {
                            // FLAW 2: Session fixation
                            // Secure mode regenerates session ID
                            if (safe) {
                                r.changeSessionId();
                                s.setAttribute(
                                    "csrf", token()
                                );
                            }
                            // Secure: 60-second idle timeout
                            // Vulnerable: unlimited idle timeout
                            s.setMaxInactiveInterval(
                                safe ? 60 : -1
                            );
                            s.setAttribute(
                                "username", rows.get(0)[0]
                            );
                            s.setAttribute(
                                "role", rows.get(0)[2]
                            );
                            s.setAttribute(
                                "displayName", rows.get(0)[3]
                            );
                            s.setAttribute("mode", mode);
                            audit(
                                safe,
                                "login",
                                rows.get(0)[0]
                            );
                            res.sendRedirect(
                                base + "/dashboard"
                            );
                            return;
                        }
                        message = "Invalid credentials";
                    }
                }
                body =
                    "<section class='panel login'>"
                    + "<h1>Welcome to EduCampus</h1>"
                    + "<p class='hint'>Sign in to your academic account.</p>"
                    + form(
                        base + "/login",
                        csrf,
                        input(
                            "Student ID / Staff ID",
                            "user_id",
                            ""
                        )
                        + "<label>Password"
                        + "<input type='password' "
                        + "name='password' required>"
                        + "</label>"
                        + "<button>Sign in</button>"
                    )
                    + "</section>";
            // ========================================
            // DASHBOARD
            // ========================================
            } else if (
                path.equals("/dashboard")
                || path.equals("/portal")
            ) {
                body =
                    "<section class='hero'>"
                    + "<small>ACADEMIC WORKSPACE / OVERVIEW</small>"
                    + "<h1>Welcome back, "
                    + h(displayName) + ".</h1>"
                    + "<span>" + h(role)
                    + " workspace · " + h(user)
                    + "</span>"
                    + "</section>"
                    + "<h2>Quick access</h2>"
                    + "<div class='cards'>"
                    + card(
                        base,
                        "/forum",
                        "Discussion forum"
                    )
                    + (
                        role.equals("Student")
                        ? card(
                            base,
                            "/student/assignment/upload",
                            "Assignments"
                        )
                        + card(
                            base,
                            "/my-grades",
                            "My grades"
                        )
                        : card(
                            base,
                            "/analytics/grades",
                            "Grade analytics"
                        )
                        + card(
                            base,
                            "/api/grades/update",
                            "Grade management"
                        )
                        + card(base, "/audit", "Audit logs")
                    )
                    + "</div>";
            } else {
                // Role-based access control
                boolean student = "Student".equals(role);
                if (!student && !"Lecturer".equals(role)) {
                    res.setStatus(403);
                    throw new IllegalArgumentException("Access denied.");
                }
                if (
                    !path.startsWith("/forum")
                    && (
                        Set.of(
                            "/student/assignment/upload",
                            "/my-grades"
                        ).contains(path) != student
                    )
                ) {
                    res.setStatus(403);
                    throw new IllegalArgumentException(
                        "Access denied."
                    );
                }
                try (
                    Connection c =
                        DBConnector.getConnection(safe)
                ) {
                    switch (path) {
                 // =================================
                 // FLAW 1: STORED XSS IN FORUM
                 // =================================
                 case "/forum":
                 case "/forum/post": {
                     // Submit comment
                     if (post) {
                         String text = val(r, "body");
                         // Basic input validation
                         if (text.isBlank() || text.length() > 1000) {
                             throw new IllegalArgumentException(
                                 "Invalid input."
                             );
                         }
                         // Secure Mode: Input validation
                         if (safe && !text.matches(
                             "[\\p{L}\\p{N}\\p{P}\\p{S}\\p{Zs}\\r\\n\\t]+"
                         )) {
                             throw new IllegalArgumentException(
                                 "Invalid comment input."
                             );
                         }
                         // Save comment into database
                         execute(
                             c,
                             "INSERT INTO posts(author,body) VALUES(?,?)",
                             user,
                             text
                         );
                         s.setAttribute("forumSuccess", true);
                         // FLAW 1: Queue the existing fixed demo only for this submission.
                         s.setAttribute("forumXssDemo", !safe && text.trim().equals(
                             "<script>alert('XSS Test')</script>"
                         ));
                         res.sendRedirect(base + "/forum");
                         return;
                     }
                     if (Boolean.TRUE.equals(s.getAttribute("forumSuccess"))) {
                         s.removeAttribute("forumSuccess");
                         message = "Comment posted successfully.";
                     }
                     // Discussion forum interface
                     body =
                         "<h1>Discussion forum</h1>"
                         + "<section class='panel'>"
                         + form(
                             base + "/forum/post",
                             csrf,
                             "<label>New comment"
                             + "<textarea name='body' "
                             + "required maxlength='1000'>"
                             + "</textarea></label>"
                             + "<button>Post comment</button>"
                         )
                         + "</section>";
                     // Consume the one-time demo flag; old posts cannot trigger it.
                     boolean showXssDemo;
                     synchronized (s) {
                         showXssDemo = !safe && Boolean.TRUE.equals(
                             s.getAttribute("forumXssDemo")
                         );
                         s.removeAttribute("forumXssDemo");
                     }
                     // Retrieve comments from database
                     for (String[] row : query(
                         c,
                         "SELECT COALESCE(u.name,p.author), "
                         + "p.body FROM posts p "
                         + "LEFT JOIN users u "
                         + "ON p.author=u.user_id "
                         + "ORDER BY p.id DESC"
                     )) {
                         String comment = row[1];
                         // Always display the author's name
                         body +=
                             "<article class='panel forum-comment'>"
                             + "<b>" + h(row[0]) + "</b>";
                         if (!safe && comment.trim().equals(
                             "<script>alert('XSS Test')</script>"
                         )) {
                             // VULNERABLE MODE:
                             // Historical demo comments never trigger the popup.
                             // Keep author's name but hide script text
                             body += "<p></p>";
                         } else {
                             // SECURE MODE:
                             // Display comment using HTML output encoding
                             body += "<p>" + h(comment) + "</p>";
                         }
                         body += "</article>";
                     }
                     // Display XSS demonstration popup
                     if (!safe && showXssDemo) {
                         body += "<script src='" + base
                              + "/static/xss-demo.js'></script>";
                     }
                     break;
                 }
                    // =================================
                    // FLAW 3: FILE UPLOAD & PATH TRAVERSAL (contained demonstration)
                    // =================================
                    case "/student/assignment/upload":
                        String pathEvidence = "";
                        String uploadMode = safe ? "Secure Mode" : "Vulnerable Mode";
                        if (post) {
                            Part f;
                            try {
                                f = r.getPart("file");
                            } catch (IllegalStateException e) {
                                throw new IllegalArgumentException("Upload rejected: Maximum request size is 2 MB.");
                            }
                            if (f == null || f.getSize() == 0) {
                                throw new IllegalArgumentException("Invalid input. Select a file.");
                            }
                            if (f.getSize() > 2097152L) {
                                throw new IllegalArgumentException("Upload rejected: File size exceeds 2 MB.");
                            }
                            String name = f.getSubmittedFileName();
                            if (name == null || name.isBlank()) {
                                throw new IllegalArgumentException("Invalid filename.");
                            }
                            Path uploadDir = Files.createDirectories(
                                root(safe).resolve("uploads")
                            ).toRealPath();
                            // One containment rule for requested, actual and test destinations.
                            java.util.function.Predicate<Path> allowed = candidate -> {
                                Path normalized = candidate.toAbsolutePath().normalize();
                                return normalized.startsWith(uploadDir)
                                    && uploadDir.equals(normalized.getParent());
                            };
                            boolean pathLike = true;
                            try {
                                Path submitted = Path.of(name);
                                pathLike = submitted.isAbsolute()
                                    || !allowed.test(uploadDir.resolve(submitted))
                                    || name.contains("/") || name.contains("\\");
                            } catch (InvalidPathException e) {
                                pathLike = true;
                            }
                            if (safe && pathLike) {
                                throw new IllegalArgumentException("Path traversal blocked. Invalid file path.");
                            }
                            if (safe && !name.matches("[A-Za-z0-9][A-Za-z0-9 _.-]{0,119}")) {
                                throw new IllegalArgumentException("Invalid filename.");
                            }
                            if (safe && !name.toLowerCase(Locale.ROOT).endsWith(".pdf")) {
                                throw new IllegalArgumentException("Upload rejected: Only PDF files are accepted.");
                            }
                            byte[] data;
                            try (InputStream in = f.getInputStream()) {
                                data = in.readAllBytes();
                            }
                            if (safe && !new String(data, 0, Math.min(5, data.length),
                                    java.nio.charset.StandardCharsets.US_ASCII).equals("%PDF-")) {
                                throw new IllegalArgumentException("Upload rejected: Invalid PDF header.");
                            }
                            // Both modes retain isolated storage; no public exposure of uploads.
                            String stored = UUID.randomUUID() + (safe ? ".pdf" : ".bin");
                            Path destination = uploadDir.resolve(stored).normalize();
                            if (!allowed.test(destination)) {
                                throw new IllegalArgumentException("Invalid storage path.");
                            }
                            Files.write(destination, data, StandardOpenOption.CREATE_NEW);
                            try {
                                execute(c,
                                    "INSERT INTO uploads(owner,name,`stored`) VALUES(?,?,?)",
                                    user, name, stored);
                            } catch (SQLException e) {
                                Files.deleteIfExists(destination);
                                throw e;
                            }
                            // Show actual storage evidence and a fixed, read-only boundary test.
                            Path testDestination = uploadDir.resolveSibling("restricted-test")
                                .resolve(stored).normalize();
                            boolean testInside = allowed.test(testDestination);
                            boolean fileExists = Files.isRegularFile(destination, LinkOption.NOFOLLOW_LINKS);
                            String webRoot = getServletContext().getRealPath("/");
                            String storageLocation = "Web root not resolved; configuration review required";
                            if (webRoot != null) {
                                Path webPath = Path.of(webRoot).toAbsolutePath().normalize();
                                if (Files.exists(webPath)) webPath = webPath.toRealPath();
                                storageLocation = destination.toRealPath().startsWith(webPath)
                                    ? "Inside web root" : "Outside web root";
                            }
                            // Display an absolute server-side preview for ordinary filenames only.
                            // This preview is never used to write a file.
                            String simulatedDestination = pathLike
                                ? "Invalid client path (preview unavailable)"
                                : uploadDir.resolve(name).toAbsolutePath().normalize().toString();
                            pathEvidence = "<section class='panel'><h2>Upload Result</h2>"
                                + "<p><strong>" + h(uploadMode) + "</strong></p>"
                                + "<p>Original filename: " + h(name) + "</p>"
                                + (safe
                                    ? "<p>Stored filename (UUID): " + h(stored) + "</p>"
                                      + "<p>Storage: Private server directory (" + h(storageLocation) + ")</p>"
                                      + "<p>File validation: PDF extension and header passed</p>"
                                    : "<p>Calculated destination (simulation): " + h(simulatedDestination) + "</p>"
                                      + "<p>File validation: Not enforced in vulnerable model</p>")
                                + "<p>Separate path traversal test: " + (testInside ? "Inside boundary" :
                                    (safe ? "Blocked by containment check" : "Unsafe destination detected (simulation)")) + "</p>"
                                + "<p><a href='" + h(base + (safe ? "/demo-private/sample.txt" : "/demo-public/sample.txt"))
                                + "'>" + h(r.getScheme() + "://" + r.getServerName() + ":" + r.getServerPort() + base + (safe ? "/demo-private/sample.txt" : "/demo-public/sample.txt")) + "</a>"
                                + " (Expected HTTP " + (safe ? "404 Not Found" : "200 OK") + ")</p>"
                                + "<p class='hint'>Fixed HTTP sample; read-only path test. Actual uploads remain private.</p></section>";
                            message = !safe && pathLike
                                ? "Assignment submitted successfully. Path traversal simulation: unsafe filename accepted; file kept in isolated storage."
                                : "Assignment submitted successfully.";
                        }
                        body =
                            "<h1>Assignment submission</h1>"
                            + "<section class='panel'>"
                            + "<p>Active mode: <strong>" + h(uploadMode) + "</strong></p>"
                            + "<form method='post' "
                            + "enctype='multipart/form-data'>"
                            + "<input type='hidden' name='csrf' "
                            + "value='" + csrf + "'>"
                            + "<label>Assignment document"
                            + "<input type='file' "
                            + "name='file' required></label>"
                            + "<button>Upload</button>"
                            + "</form>"
                            + (safe ? "<p class='hint'>PDF only · Maximum request size 2 MB.</p>" : "<p class='hint'>Maximum request size 2 MB.</p>")
                            + "</section>"
                            + pathEvidence
                            + "<section class='panel'>"
                            + "<h2>My submissions</h2>";
                        List<String[]> submissions = query(c,
                            "SELECT name FROM uploads WHERE owner=? ORDER BY id DESC", user);
                        body += "<div class='table-scroll'><table><thead><tr><th>File name</th><th>Status</th></tr></thead><tbody>";
                        if (submissions.isEmpty()) {
                            body += "<tr><td colspan='2' class='empty'>No submissions yet.</td></tr>";
                        }
                        for (String[] row : submissions) {
                            body += "<tr><td>" + h(row[0]) + "</td><td><span class='submitted'>Submitted</span></td></tr>";
                        }
                        body += "</tbody></table></div></section>";
                        break;
                    // =================================
                    // STUDENT: MY GRADES
                    // =================================
                    case "/my-grades":
                        body =
                            "<h1>My grades</h1>"
                            + "<p>Student: "
                            + h(displayName) + "</p>"
                            + "<p>Student ID: "
                            + h(user) + "</p>"
                            + table(
                                new String[]{
                                    "Course Code",
                                    "Mark / 100"
                                },
                                query(
                                    c,
                                    "SELECT course,mark "
                                    + "FROM grades "
                                    + "WHERE student=? "
                                    + "ORDER BY id",
                                    user
                                )
                            );
                        break;
                    // =================================
                    // FLAW 5: SQL INJECTION SIMULATION
                    // =================================
                    case "/analytics/grades":
                        String course = Objects.toString(
                            r.getParameter("course_id"),
                            "TTTK2113"
                        ).trim().toUpperCase(Locale.ROOT);
                        List<String[]> rows;
                        // Simulate unsafe query outcome
                        if (
                            !safe
                            && course.equals(
                                "TTTK2113 OR 1=1"
                            )
                        ) {
                            rows = query(
                                c,
                                "SELECT g.id,g.course,"
                                + "g.student,u.name,g.mark "
                                + "FROM grades g "
                                + "LEFT JOIN users u "
                                + "ON g.student=u.user_id "
                                + "ORDER BY g.id"
                            );
                            message =
                                "Simulated unsafe query: "
                                + "all sample records returned.";
                        // Secure validation of course codes
                        } else if (
                            Set.of(
                                "TTTK2113",
                                "TTTN3061"
                            ).contains(course)
                        ) {
                            rows = query(
                                c,
                                "SELECT g.id,g.course,"
                                + "g.student,u.name,g.mark "
                                + "FROM grades g "
                                + "LEFT JOIN users u "
                                + "ON g.student=u.user_id "
                                + "WHERE g.course=? "
                                + "ORDER BY g.id",
                                course
                            );
                        } else if (safe) {
                            throw new IllegalArgumentException(
                                "Invalid course code."
                            );
                        } else {
                            rows = List.of();
                        }
                        body =
                            "<h1>Grade analytics</h1>"
                            + "<section class='panel'>"
                            + "<form method='get'>"
                            + input(
                                "Course Code",
                                "course_id",
                                course
                            )
                            + "<button>Search</button>"
                            + "</form>"
                            + "<p>Available courses: "
                            + "TTTK2113 and TTTN3061</p>"
                            + "</section>"
                            + table(
                                new String[]{
                                    "ID",
                                    "Course",
                                    "Student ID",
                                    "Student Name",
                                    "Mark"
                                },
                                rows
                            );
                        break;
                    // =================================
                    // FLAW 4: STACK LEAKS AND LOG FORGING
                    // =================================
                    case "/api/grades/update":
                        if (post) {
                            audit(
                                safe,
                                "grade_update_attempt",
                                val(r, "note")
                            );
                            try {
                                int id = Integer.parseInt(
                                    val(r, "id")
                                );
                                int mark = Integer.parseInt(
                                    val(r, "mark")
                                );
                                if (mark < 0 || mark > 100) {
                                    throw new NumberFormatException();
                                }
                                if (
                                    query(
                                        c,
                                        "SELECT id FROM grades "
                                        + "WHERE id=?",
                                        id
                                    ).isEmpty()
                                ) {
                                    throw new IllegalArgumentException(
                                        "Grade record not found."
                                    );
                                }
                                execute(
                                    c,
                                    "UPDATE grades "
                                    + "SET mark=? WHERE id=?",
                                    mark,
                                    id
                                );
                                audit(safe, "grade_update_success", "actor=" + user + " id=" + id);
                                message = "Grade updated.";
                            } catch (NumberFormatException e) {
                                audit(
                                    safe,
                                    "validation_error",
                                    "Invalid grade input"
                                );
                                if (safe) {
                                    res.setStatus(400);
                                    message = "Invalid grade input. Please enter a valid grade.";
                                    getServletContext().log("Grade input validation failed");
                                } else {
                                    res.setStatus(500);
                                    message = "Simulated Stack Trace Disclosure: "
                                        + "java.lang.NumberFormatException "
                                        + "at educampus.PortalServlet.service() "
                                        + "- HTTP 500 Internal Server Error";
                                }
                            }
                        }
                        body =
                            "<h1>Grade management</h1>"
                            // Display all student grade records
                            + table(
                                new String[]{
                                    "ID",
                                    "Course",
                                    "Student ID",
                                    "Student Name",
                                    "Mark"
                                },
                                query(
                                    c,
                                    "SELECT g.id,g.course,"
                                    + "g.student,u.name,g.mark "
                                    + "FROM grades g "
                                    + "LEFT JOIN users u "
                                    + "ON g.student=u.user_id "
                                    + "ORDER BY g.id"
                                )
                            )
                            + "<section class='panel'>"
                            + form(
                                base + path,
                                csrf,
                                input(
                                    "Grade record ID",
                                    "id",
                                    "1"
                                )
                                + input(
                                    "Mark",
                                    "mark",
                                    "85"
                                )
                                + "<label>Audit note"
                                + "<textarea name='note'>"
                                + "</textarea></label>"
                                + "<button>Update grade</button>"
                            )
                            + "</section>";
                        break;
                    // =================================
                    // LECTURER: AUDIT LOGS
                    // =================================
                    case "/audit": {
                        if (!"Lecturer".equals(role)) {
                            res.setStatus(403);
                            throw new IllegalArgumentException("Access denied.");
                        }
                        body = renderAuditPage(r, safe, base);
                        break;
                    }
                    default:
                        res.setStatus(404);
                        body = "<h1>Not found</h1>";
                    }
                }
            }
        } catch (IllegalArgumentException e) {
            if (res.getStatus() == 200) {
                res.setStatus(400);
            }
            body = "<h1>Request rejected</h1>";
            message = e.getMessage();
        } catch (Exception e) {
            getServletContext().log(
                "Portal request failed", e
            );
            res.setStatus(500);
            body = "<h1>Unexpected error</h1>";
            message = "Check server configuration.";
        }
        // ========================================
        // NAVIGATION MENU
        // ========================================
        String nav = "";
        if (user != null) {
            nav =
                "<nav><small>WORKSPACE</small>"
                + link(
                    base,
                    "/dashboard",
                    "Overview"
                )
                + link(
                    base,
                    "/forum",
                    "Discussion forum"
                )
                + (
                    "Student".equals(role)
                    ? link(
                        base,
                        "/student/assignment/upload",
                        "Assignments"
                    )
                    + link(
                        base,
                        "/my-grades",
                        "My grades"
                    )
                    : "<small>ACADEMIC MANAGEMENT</small>"
                    + link(
                        base,
                        "/analytics/grades",
                        "Grade analytics"
                    )
                    + link(
                        base,
                        "/api/grades/update",
                        "Grade management"
                    )
                    + "<small>SECURITY LAB</small>"
                    + link(base, "/audit", "Audit logs")
                )
                + form(
                    base + "/logout",
                    csrf,
                    "<button>Sign out</button>"
                )
                + "</nav>";
        }
        // ========================================
        // WEBSITE LAYOUT
        // ========================================
        res.getWriter().print(
            "<!DOCTYPE html>"
            + "<html lang='en'>"
            + "<head>"
            + "<meta charset='utf-8'>"
            + "<meta name='viewport' "
            + "content='width=device-width, initial-scale=1'>"
            + "<title>EduCampus | Academic Portal</title>"
            + "<link rel='stylesheet' href='"
            + base + "/static/style.css'>"
            + "</head><body>"
            + "<header>"
            + "<b>EduCampus "
            + "<small>ACADEMIC PORTAL</small></b>"
            + "<span class='mode " + mode + "'>"
            + mode.toUpperCase(Locale.ROOT)
            + " LAB</span>"
            + "<span>"
            + (user == null ? "" : h(displayName) + " · " + h(role))
            + "</span>"
            + "</header>"
            + "<div class='modebar'>"
            + "<div>"
            + "<strong>Lab mode</strong>"
            + "</div>"
            + form(
                base + "/switch-mode",
                csrf,
                "<button name='mode' "
                + "value='vulnerable' "
                + "class='mode-choice danger "
                + (!safe ? "active' disabled" : "'")
                + ">Vulnerable Mode</button>"
                + "<button name='mode' "
                + "value='secure' "
                + "class='mode-choice safe "
                + (safe ? "active' disabled" : "'")
                + ">Secure Mode</button>"
            )
            + "</div>"
            + "<div class='layout' >"
            + nav
            + "<main class='" + (user == null ? "guest" : "workspace") + "'>"
+ (
	    message.isEmpty()
	    ? ""
	    // FLAW 2: Session Timeout Notification
	    : message.startsWith("Session Timeout:")
	    ? "<div class='session-timeout' role='alert'>"
	        + "<div class='timeout-icon'>⚠</div>"
	        + "<h2>Session Timeout</h2>"
	        + "<p>Your session has expired due to inactivity.</p>"
	        + "<p>Please log in again to continue.</p>"
	        + "</div>"
	    // Other system notifications
	     : "<p class='notice "
            + (res.getStatus() >= 400 || message.equals("Invalid credentials")
                || message.startsWith("Simulated Stack Trace Disclosure")
                ? "error"
                : message.equals("Grade updated.")
                    || message.startsWith("Assignment submitted successfully.")
                    || message.equals("Comment posted successfully.")
                ? "success" : "")
            + "' role='status'>" + h(message) + "</p>"
	)
            + body
            + "<footer>EduCampus · "
            + "Academic Portal · Teaching lab</footer>"
            + "</main></div></body></html>"
        );
    }
}
