package educampus;
import java.sql.*;
// Explicit one-time reset of the two fictional demo accounts only.
public class MigrateDemoPasswords {
    public static void main(String[] args) throws Exception {
        for(boolean secure:new boolean[]{false,true}) {
            try(Connection c=DBConnector.getConnection(secure); PreparedStatement p=c.prepareStatement("UPDATE users SET password=? WHERE name=? AND role=?")) {
                for(String name:new String[]{"student","lecturer"}) {
                    p.setString(1,PasswordUtil.hashPassword("Demo123!"));
                    p.setString(2,name);p.setString(3,name.equals("student")?"Student":"Lecturer");
                    System.out.println((secure?"Secure":"Vulnerable")+" / "+name+": "+p.executeUpdate()+" row updated");
                }
            }
        }
    }
}
