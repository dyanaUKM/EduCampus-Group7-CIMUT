package educampus;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;

public class DBConnector {

    public static Connection getConnection(boolean secure)
            throws SQLException {

        // Load MySQL JDBC Driver
        try {
            Class.forName("com.mysql.cj.jdbc.Driver");

        } catch (ClassNotFoundException e) {
            throw new SQLException(
                    "MySQL JDBC Driver not found.", e);
        }

        // Select database based on security mode
        String database = secure
                ? "educampus_secure"
                : "educampus_vulnerable";

        String url = "jdbc:mysql://127.0.0.1:3306/" + database;

        String username;
        String password;

        if (!secure) {

            // FLAW 6: Vulnerable credential demonstration
            // Dummy credentials for educational purposes only
            String demoUsername = "demo_admin";
            String demoPassword = "DemoPassword123";

            // Display dummy credentials in Eclipse Console
            System.out.println("[VULNERABLE MODE]");
            System.out.println("Hardcoded Username: " + demoUsername);
            System.out.println("Hardcoded Password: " + demoPassword);

            // Actual database connection uses external credentials
            username = System.getenv("EDU_VULNERABLE_DB_USER");
            password = System.getenv("EDU_VULNERABLE_DB_PASSWORD");

        } else {

            // FLAW 6 FIX: Secure credential management
            // Retrieve credentials from environment variables
            username = System.getenv("EDU_SECURE_DB_USER");
            password = System.getenv("EDU_SECURE_DB_PASSWORD");

            System.out.println("[SECURE MODE]");
            System.out.println("Database credentials loaded externally.");

        }

        // Default database username
        if (username == null || username.isBlank()) {
            username = "educampus";
        }

        // Retrieve fallback password
        if (password == null || password.isBlank()) {
            password = System.getenv("EDU_DB_PASSWORD");
        }

        // Validate database configuration
        if (password == null || password.isBlank()) {
            throw new SQLException(
                    "Database configuration is missing.");
        }

        // Establish database connection
        return DriverManager.getConnection(
                url, username, password);
    }
}