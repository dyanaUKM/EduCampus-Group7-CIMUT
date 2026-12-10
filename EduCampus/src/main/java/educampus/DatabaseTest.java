package educampus;

import java.sql.Connection;
import java.sql.SQLException;

public class DatabaseTest {

    public static void main(String[] args) {

        // Test Vulnerable Mode database
        testConnection(false, "Vulnerable Mode");

        // Test Secure Mode database
        testConnection(true, "Secure Mode");
    }

    private static void testConnection(
            boolean secure, String mode) {

        try (Connection conn =
                DBConnector.getConnection(secure)) {

            System.out.println(
                    mode + ": Connection successful!"
            );

        } catch (SQLException e) {

            System.out.println(
                    mode + ": Connection failed."
            );

            System.out.println(e.getMessage());
        }
    }
}