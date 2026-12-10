# EduCampus Integrated Student Portal & Grade Roster Engine
TTTN3133 Secure Programming | Group Project 1
Semester I 2026/2027 | Case Study 3

## 1. PROJECT OVERVIEW

EduCampus is a Java-based academic portal developed as a teaching laboratory for Case Study 3. The case study describes a higher education platform serving more than 30,000 students and faculty. This implementation is a small local prototype, not a production deployment or a capacity-tested system.

The project demonstrates six security weaknesses and their corresponding mitigations through Vulnerable Mode and Secure Mode. Both modes use separate databases and isolated file storage. The objective is to understand vulnerability root causes, evaluate security controls and improve secure programming practices.

## 2. SYSTEM FEATURES

Student: sign in using student ID, view dashboard, post forum comments, submit assignments, view own grades and sign out.
Lecturer: sign in using staff ID, view dashboard, participate in forum, manage grades, search grade analytics, view audit logs and sign out.
Security mode selection: switching modes invalidates the current session and requires a new login. Secure Mode is the default for a new session.

## 3. TECHNOLOGIES AND REQUIREMENTS

- Java JDK 21
- Eclipse IDE for Enterprise Java and Web Developers (WTP)
- Apache Tomcat 10.1 (Jakarta Servlet 6.0)
- MySQL Server, running locally on port 3306
- MySQL Connector/J (bundled JAR in WEB-INF/lib)
- HTML, CSS and JavaScript; JDBC and Java Servlets
- Python 3 and/or Semgrep CLI for optional static analysis

## 4. PROJECT STRUCTURE

Extract EduCampus_Cimut(1).zip. The Eclipse project is the inner EduCampus directory containing .project and .classpath.

    EduCampus/
      validation.txt
      EduCampus/
        .project, .classpath, .settings/
        src/main/java/educampus/
          PortalServlet.java          Main routes, UI and security controls
          DBConnector.java            Database selection and configuration
          DatabaseTest.java           Connection checks for both modes
          PasswordUtil.java           Password hashing and verification
          MigrateDemoPasswords.java   Optional demo-account reset utility
        src/main/webapp/
          WEB-INF/web.xml             Session and cookie configuration
          WEB-INF/lib/                MySQL JDBC driver
          static/style.css            Website styling
          static/xss-demo.js          Contained XSS demonstration
          META-INF/MANIFEST.MF         Web application metadata
        build/classes/                Compiled Java classes
        sast/
          educampus-java.yaml         Custom Semgrep rules
          sast_scan.py                Offline pattern-based scanner
          semgrep_console.txt         Semgrep scan output
          semgrep_results.json        Semgrep findings

## 5. DATABASE SETUP

The ZIP does not include a database export or SQL initialization script. Restore the group's existing MySQL databases from a separately supplied backup before running the portal. Both databases must contain compatible tables and valid sample records. The following schema summary is derived from the Java queries, not a complete database dump:

    educampus_vulnerable
    educampus_secure

    users: user_id, password, role, name
    posts: id, author, body
    uploads: id, owner, name, stored
    grades: id, course, student, mark

Use fictional student and lecturer records. Passwords must be stored in the PBKDF2 format supported by PasswordUtil.java. Roles must be Student or Lecturer. Sample course codes used by analytics are TTTK2113 and TTTN3061. Use a dedicated MySQL account with only the required privileges on the two lab databases.

## 6. INSTALLATION AND RUNNING IN ECLIPSE

1) Extract the ZIP. Open Eclipse and select File > Import > General > Existing Projects into Workspace. Select the inner EduCampus project folder and finish the import.
2) Configure JDK 21 in Window > Preferences > Java > Installed JREs. Configure Apache Tomcat 10.1 under Server > Runtime Environments. Ensure the project targets Java 21 and Dynamic Web Module 6.0.
3) Start MySQL and restore the two databases described above. The JDBC driver is already included in WEB-INF/lib.
4) In the Servers view, create or select the Tomcat 10.1 server and add the EduCampus project using Add and Remove. Ensure its context path is /EduCampus.
5) Stop Tomcat before editing its launch configuration. Double-click the server and open its launch configuration, then select the Environment tab. Configure the database credentials using the following variable names (replace placeholders with your own local credentials):

    EDU_SECURE_DB_USER=<local database username>
    EDU_SECURE_DB_PASSWORD=<local database password>
    EDU_VULNERABLE_DB_USER=<local database username>
    EDU_VULNERABLE_DB_PASSWORD=<local database password>

If a mode-specific username is absent, DBConnector defaults to educampus. If a mode-specific password is absent, it checks EDU_DB_PASSWORD. Do not commit real passwords to Git or include them in screenshots.

6) Save the launch configuration. Clean the project if necessary, publish the module and start Tomcat.
7) Open http://localhost:8080/EduCampus/login in a browser. Select the required mode and sign in using an existing sample Student or Lecturer account from the corresponding database.
8) Optional: run DatabaseTest.java as a Java Application with the same environment variables and JDBC driver on its runtime classpath. Both connection checks should succeed. This standalone launch does not automatically inherit the Tomcat launch configuration.

MigrateDemoPasswords.java is not required for normal startup. It updates only records matching the specific demo names and roles in its source. Do not run it on real user data or assume it creates accounts.

## 7. Case Study 3: Security Controls and Demonstration Summary

### Flaw 1 - Stored XSS in Forum (C5; CWE-79)
Location: PortalServlet.java, /forum and /forum/post; static/xss-demo.js.
Case study risk: stored unencoded comments can execute script in another user's browser and compromise sessions.
Lab comparison: Vulnerable Mode displays a predefined demonstration alert. Secure Mode displays comments as encoded text. The application uses HTML output encoding through h(), basic input validation and a Content Security Policy. The alert is a contained simulation, not actual cookie theft or unrestricted script execution.

### Flaw 2 - Session Fixation and No Timeouts (C6; CWE-384, CWE-613)
Location: PortalServlet.java and WEB-INF/web.xml.
Case study risk: unchanged session identifiers and unlimited idle sessions can expose authenticated sessions to unauthorized reuse.
Lab comparison: Vulnerable Mode does not regenerate the session ID on login and uses an unlimited idle timeout. Secure Mode regenerates the session ID and CSRF token on successful login, uses a 60-second idle timeout and redirects expired sessions to login. The short timeout is for demonstration. Cookie-only tracking and HttpOnly are configured for both modes.

### Flaw 3 - File Upload and Path Traversal (C8; CWE-434, CWE-22)
Location: PortalServlet.java, /student/assignment/upload.
Case study risk: unrestricted uploads and trusted filenames may lead to unsafe file execution or access outside the intended directory.
Lab comparison: Vulnerable Mode accepts unsupported file types and unsafe filename patterns. Secure Mode validates filename patterns, PDF extension and PDF header. Both modes use generated UUID filenames, normalized destination checks, isolated storage outside the web root and a 2 MB multipart limit. Actual directory escape and web shell execution are not implemented. A PDF header check alone is not comprehensive malware detection.

### Flaw 4 - Stack Leaks and Log Forging (C7; CWE-209, CWE-117)
Location: PortalServlet.java, /api/grades/update, audit() and json().
Case study risk: internal exception details expose implementation information; unencoded log input can undermine audit integrity.
Lab comparison: Vulnerable Mode returns a simulated internal exception message with HTTP 500 and writes unescaped audit text. Secure Mode returns a generic validation message with HTTP 400 and records structured JSON with escaped control characters. The lecturer can review audit records using the Audit Logs page.

### Flaw 5 - SQL Injection in Grade Analytics (C4; CWE-89)
Location: PortalServlet.java, /analytics/grades and query().
Case study risk: concatenating user input into SQL can expose unrelated grade records.
Lab comparison: Vulnerable Mode simulates the result of an unsafe query using a predefined branch that returns all sample records. Secure Mode validates the course against an allowlist and uses a bound course parameter. Both modes use PreparedStatement; actual SQL injection is not implemented.

### Flaw 6 - Hardcoded Database Password (C9 and C11; CWE-798)
Location: DBConnector.java and compiled DBConnector.class.
Case study risk: embedded database credentials can remain visible in source and compiled files.
Lab comparison: Vulnerable Mode contains and prints fictional credential strings for demonstration. Secure Mode retrieves database credentials from environment variables and does not print their values. Actual database connections in both modes use external credentials. Because both branches are compiled into the same class, the dummy strings remain in the shared artifact even when Secure Mode is selected. A production build must remove the demonstration branch entirely.

## 8. LOCAL TESTING GUIDE

Use only the supplied localhost teaching application and fictional records. Select each mode before signing in; use equivalent sample accounts and data in both databases. Record observed results rather than assuming every test passes.

| Flaw | Test procedure | Vulnerable Mode expected result | Secure Mode expected result |
|---|---|---|---|
| 1: Stored XSS | Sign in as a student, post a normal comment, and reopen the forum. Review the existing contained alert demonstration in the source and compare its recorded report evidence with secure rendering. | Predefined demonstration alert is supported; ordinary comments display normally. | Comments are rendered as encoded text; no demonstration alert. |
| 2: Session fixation and timeout | Sign in, leave the application idle for more than 60 seconds, then reopen the dashboard. Review the login session regeneration code. | Session remains active after inactivity. | Login is required again after expiry; session ID regeneration is enabled. |
| 3: File upload | As a student, submit a harmless TXT file and a valid small PDF through Assignments in each mode. Review filename validation and storage code. | Unsupported file type may be accepted into isolated storage. | TXT rejected; valid PDF accepted. |
| 4: Error handling and logging | As a lecturer, review grade validation and Audit Logs; submit a normal grade update on a fictional record and compare the audit formats. Review existing invalid-input test evidence in the report. | Plain-text audit records; simulated internal error disclosure on invalid numeric input. | Structured JSON audit records; generic validation error on invalid numeric input. |
| 5: SQL injection | As a lecturer, search for a valid course in Grade Analytics and compare the results with the existing simulation evidence and the source-level course filter. | Normal search is filtered; the contained demonstration branch returns sample records without a course filter. | Valid course search is filtered; unsupported course codes are rejected. |
| 6: Hardcoded database password | Sign in using an existing portal account in each mode and review DBConnector.java and the Eclipse Console. Do not use database credentials as portal login credentials. | Fictional hardcoded credential demonstration appears in the console. | Console reports external credential loading without displaying real values. |

Capture the relevant source code and observed output for each mode. Redact real passwords, session identifiers and personal data. These checks are local functional comparisons and source reviews, not proof of successful exploitation.

## 8A. ADDITIONAL SECURITY FEATURES

- Server-side role checks and authenticated access restrictions.
- Student grade and assignment queries scoped to the authenticated user.
- PBKDF2-HMAC-SHA256 password hashing with 600,000 iterations, random 16-byte salt and 256-bit derived key; constant-time hash comparison.
- CSRF token validation for secure POST requests and mode switching.
- Prepared statements for database queries and updates.
- Cache-Control: no-store, X-Content-Type-Options: nosniff and Content Security Policy.
- Separate mode-specific databases, upload directories and audit logs.

## 9. STATIC APPLICATION SECURITY TESTING (SAST)

The sast directory includes seven custom rules, a Python pattern-based scanner and Semgrep results. The supplied Semgrep JSON report contains 10 findings (5 ERROR and 5 WARNING), mapped to the six case study flaws. These findings are expected to include intentional demonstration branches and must be interpreted with source review; they do not prove that all reported issues are exploitable. The offline scanner skips comment lines. The supplied semgrep_console.txt reports a successful scan of five Java files using seven rules. The separate validation.txt records failed invocations, not successful validation. The offline scanner is an alternative, not the official Semgrep engine.

From the inner project directory, optional scan commands are:

    python sast/sast_scan.py src/main/java --json sast/offline_new.json
    semgrep scan --config sast/educampus-java.yaml src/main/java --json --output sast/semgrep_new.json

Install Semgrep in a supported environment (for example WSL on Windows) using `python3 -m pip install semgrep` in a Python virtual environment. Run `semgrep --version` to verify installation. Run commands from the inner project directory, where `sast/educampus-java.yaml` exists. Install Python 3 for the offline alternative. Review findings manually, distinguish simulations from actual weaknesses and retain evidence for the SAST audit report. These commands overwrite the named JSON outputs; preserve the original evidence if required.

## 10. RUNTIME FILES AND TROUBLESHOOTING

Uploads and audit logs are created under the Java temporary directory:

    <java.io.tmpdir>/educampus-java/secure/uploads/
    <java.io.tmpdir>/educampus-java/secure/audit.log
    <java.io.tmpdir>/educampus-java/vulnerable/uploads/
    <java.io.tmpdir>/educampus-java/vulnerable/audit.log

The exact temporary directory depends on the Tomcat JVM configuration. These files are not included in the ZIP.

HTTP 404: check the Tomcat module, context path, servlet deployment and Console. Publish or clean the server if required.
Unstyled page: check that static/style.css is deployed under the web application root.
Database connection error: check MySQL service, database names, JDBC driver, account privileges and environment variables. Restart Tomcat after changing launch variables.
Invalid credentials: use an existing application account with a compatible password hash; database credentials are not portal login credentials.
Session timeout: sign in again after inactivity in Secure Mode.

## 11. PROJECT DELIVERABLES AND LIMITATIONS

The case study requires DFDs with trust boundaries, STRIDE threat modeling, vulnerability classification, SAST audit, secure code refactoring, live demonstration and technical documentation. The supplied ZIP contains the application and SAST artifacts; the report, diagrams, database backup and presentation should be supplied separately as applicable.

This project is intended only for authorized local educational use with fictional data. It is not production-ready: vulnerable demonstration branches remain in the shared application, local HTTP is used, and no independent runtime, penetration or scalability validation is claimed by this README. Remove demonstration code and dummy credentials, enforce HTTPS and secure cookie settings, review authorization and logging, and conduct further testing before any real deployment.

Reference: TTTN3133 Secure Programming, Group Project Case Studies, Semester I 2026/2027, Case Study 3: EduCampus Integrated Student Portal & Grade Roster Engine.