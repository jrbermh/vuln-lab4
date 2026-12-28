# Vuln-Lab v4 (Spring Boot / Java Servlet)

Versión parcial del laboratorio educativo con **Path Traversal y CSRF corregidos**, manteniendo intactas las vulnerabilidades de **SQLi, XSS, SSRF y CMDi** respecto al proyecto original.

## Cambios aplicados
- **CSRF (`SecurityConfig.java` y `/api/change-password`)**: Reactivación de la protección CSRF en Spring Security (`CookieCsrfTokenRepository`), configuración `SameSite=Strict` en cookies de sesión y añadido de `GET /api/csrf-token` para obtener el token en peticiones legítimas.
- **Path Traversal (`/api/file`)**: Resolución y normalización canónica mediante `java.nio.file.Path` (`basePath.resolve(filename).normalize()`), verificando que la ruta resultante comience estrictamente dentro de `/tmp/docs`.

## Ejecución
```bash
mvn spring-boot:run
```
