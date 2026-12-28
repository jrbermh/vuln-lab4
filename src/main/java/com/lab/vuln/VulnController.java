package com.lab.vuln;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

import java.io.*;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api")
public class VulnController {

    @Autowired
    private JdbcTemplate jdbcTemplate;

    // 1. SQL Injection (VULNERABLE)
    @GetMapping("/user")
    public List<Map<String, Object>> getUser(HttpServletRequest request) {
        String username = request.getParameter("username");
        String sql = "SELECT id, username, role FROM users WHERE username = '" + username + "'";
        return jdbcTemplate.queryForList(sql);
    }

    // 2. Cross-Site Scripting (VULNERABLE)
    @GetMapping("/greet")
    public void greet(HttpServletRequest request, HttpServletResponse response) throws IOException {
        String name = request.getParameter("name");
        response.setContentType("text/html;charset=UTF-8");
        PrintWriter out = response.getWriter();
        out.println("<html><body><h1>Hola, " + name + "</h1></body></html>");
    }

    // 3. Server-Side Request Forgery (VULNERABLE)
    @GetMapping("/fetch")
    public String fetchUrl(@RequestParam String url) throws IOException {
        URL targetUrl = new URL(url);
        HttpURLConnection conn = (HttpURLConnection) targetUrl.openConnection();
        conn.setRequestMethod("GET");

        try (BufferedReader in = new BufferedReader(new InputStreamReader(conn.getInputStream()))) {
            StringBuilder content = new StringBuilder();
            String line;
            while ((line = in.readLine()) != null) {
                content.append(line);
            }
            return content.toString();
        }
    }

    // Endpoint auxiliar para obtener un token CSRF válido en peticiones legítimas
    @GetMapping("/csrf-token")
    public Map<String, String> getCsrfToken(CsrfToken token) {
        return Map.of(
            "headerName", token.getHeaderName(),
            "parameterName", token.getParameterName(),
            "token", token.getToken()
        );
    }

    // 4. Cross-Site Request Forgery (CORREGIDO: Protegido por Spring Security CSRF + SameSite=Strict)
    @PostMapping("/change-password")
    public String changePassword(@RequestParam String username, @RequestParam String newPassword) {
        String sql = "UPDATE users SET password = ? WHERE username = ?";
        int rows = jdbcTemplate.update(sql, newPassword, username);
        return rows > 0 ? "Contraseña actualizada" : "Usuario no encontrado";
    }

    // 5. Path Traversal (CORREGIDO: Normalización de ruta y verificación estricta del directorio base)
    @GetMapping("/file")
    public String readFile(@RequestParam String filename) throws IOException {
        if (filename == null || filename.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Nombre de archivo requerido");
        }

        Path basePath = Paths.get("/tmp/docs").toAbsolutePath().normalize();
        Path resolvedPath = basePath.resolve(filename).normalize();

        if (!resolvedPath.startsWith(basePath) || resolvedPath.equals(basePath)) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Acceso denegado: ruta fuera del directorio permitido");
        }

        if (!Files.exists(resolvedPath) || !Files.isRegularFile(resolvedPath)) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Archivo no encontrado");
        }

        return Files.readString(resolvedPath);
    }

    // 6. OS Command Injection (VULNERABLE)
    @GetMapping("/ping")
    public String pingHost(@RequestParam String host) throws IOException {
        String os = System.getProperty("os.name").toLowerCase();
        ProcessBuilder pb;

        if (os.contains("win")) {
            pb = new ProcessBuilder("cmd.exe", "/c", "ping -n 1 " + host);
        } else {
            pb = new ProcessBuilder("sh", "-c", "ping -c 1 " + host);
        }

        Process process = pb.start();
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(process.getInputStream()))) {
            StringBuilder output = new StringBuilder();
            String line;
            while ((line = reader.readLine()) != null) {
                output.append(line).append("\n");
            }
            return output.toString();
        }
    }
}
