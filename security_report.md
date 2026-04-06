# kkFileView 白盒安全测试报告 (基于 OWASP WSTG)

## 1. 概述
本次测试针对 `kkFileView` 项目的源代码及依赖项进行白盒安全审计。审计遵循 OWASP WSTG（Web 安全测试指南）的原则，重点关注 RCE、SSRF、Path Traversal、XSS 以及第三方依赖的已知漏洞（CVE）。

## 2. 依赖项 CVE 审查
通过审查项目的 `pom.xml`，发现以下潜在的易受攻击依赖项：
*   **XStream (1.4.20)**: 该版本存在多个高危的远程代码执行（RCE）CVE（例如 CVE-2022-41966, CVE-2021-39144 等，具体取决于使用配置）。由于项目中使用了 `XStream` 进行 XML 序列化/反序列化，如果处理不可信输入，极易导致 RCE。
*   **Log4j / Logback / 其他日志组件**: 需确认是否涉及 CVE-2021-44228 等漏洞（目前基于 Spring Boot 的配置，若包含旧版本 Log4j2 可能受影响）。
*   **Apache POI / PDFBox**: 处理恶意的 Office 或 PDF 文档时，旧版本可能受到 DoS 或其他解析漏洞的影响。

**建议**:
*   升级 `XStream` 到最新安全版本（如 1.4.21+），或者配置 XStream 的安全框架（Security Framework）以限制可被反序列化的类。
*   使用依赖扫描工具（如 OWASP Dependency-Check）集成到 CI/CD 流程中，定期更新第三方组件。

## 3. 业务代码安全审计

### 3.1 跨站脚本攻击 (XSS) - OWASP 类别: 注入
*   **发现点**: 在 `OnlinePreviewController.java` 的 `picturesPreview` 等方法中，虽然对部分 URL 参数调用了 `KkFileUtils.htmlEscape()` 进行处理，但仍有部分错误信息和文件名直接在模板或响应中输出，可能带来反射型 XSS 的风险。
*   **分析**: 当解码失败时，例如 `String.format(BASE64_DECODE_ERROR_MSG, "url")` 错误信息直接返回给用户，可能导致攻击者注入恶意脚本。
*   **建议**: 在所有将不可信数据输出到前端（如文件名、报错信息中的 URL）的地方，严格进行 HTML 实体编码或使用前端框架的安全渲染机制。

### 3.2 服务端请求伪造 (SSRF) - OWASP 类别: 注入 / 伪造
*   **发现点**: `OnlinePreviewController.java` 中的 `getCorsFile` 方法和 `DownloadUtils.java` 的 `downLoad` 方法。
*   **分析**:
    1. 在 `getCorsFile` 和 `downLoad` 中，系统会根据用户传入的 URL（如 `http://`, `https://`, `ftp://`）发起网络请求获取文件内容。
    2. 虽然代码中做了 `!urlPath.toLowerCase().startsWith("http")` 等基础协议校验，但**缺少对目标 IP/域名的限制（例如未限制对内网 IP 的访问）**。
    3. 攻击者可以利用这个接口请求内网敏感服务（如 `127.0.0.1:6379`，云元数据 `169.254.169.254` 等），造成 SSRF 漏洞。
    4. 并且，在 `DownloadUtils` 中，HTTP 请求会跟随重定向 (`setRedirectStrategy(new DefaultRedirectStrategy())`)，这可能被用于绕过某些防御机制并访问内部服务。
*   **建议**:
    *   实现严格的白名单机制，或者禁止访问私有 IP 地址段（如 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 127.0.0.0/8 等）。
    *   限制或谨慎处理 HTTP 重定向，防止攻击者通过重定向访问内网。

### 3.3 路径遍历 (Path Traversal) / 任意文件读取 - OWASP 类别: 访问控制损坏
*   **发现点**: `FileController.java` 的 `fileUpload`, `deleteFile` 以及 `RarUtils.java`、`DownloadUtils.java` 中的文件路径处理。
*   **分析**:
    1. 在 `KkFileUtils.isIllegalFileName(fileName)` 中，使用了黑名单 (`../`, `./`, `..\` 等) 来防止路径穿越。
    2. 然而，在某些操作（如 `directory` 接口，解压操作）中，如果绕过了黑名单，或者解码处理不当，仍有可能导致目录遍历读取到其他系统文件。黑名单机制相对脆弱，可能被通过二次 URL 编码或其他变体绕过。
*   **建议**:
    *   不要依赖黑名单校验。获取文件操作路径后，应使用 `File.getCanonicalPath()` 获取规范路径，并检查该路径是否严格位于预期的安全目录 (`fileDir`) 内。
    *   例如：`if (!canonicalPath.startsWith(new File(fileDir).getCanonicalPath())) { throw new SecurityException(); }`。

### 3.4 远程代码执行 (RCE) / 任意文件上传
*   **发现点**: `FileController.java` 的 `fileUpload` 方法。
*   **分析**:
    1. 上传文件时，使用 `KkFileUtils.isAllowedUpload(fileName)` 检查扩展名，而该方法是通过比对 `ConfigConstants.getProhibit()`（禁止上传的类型）来实现的，这是一个**黑名单机制**。
    2. 黑名单容易被绕过（例如，若攻击者找到解析漏洞或可以上传 `.jspx`, `.php5` 等未在黑名单中的执行脚本）。如果服务部署在可执行这些脚本的容器中，则会导致严重的 RCE。
*   **建议**:
    *   将文件上传的类型校验从黑名单 (`Prohibit`) 改为**白名单**机制，只允许预期的办公文档、图片格式。
    *   上传的文件不应保存在 web 目录下，并且确保静态资源目录不具有执行脚本的权限。
    *   如前文所述，修复或升级带有反序列化 RCE 的依赖库 (XStream)。

## 4. 结论与建议
kkFileView 提供了强大的文件预览功能，但也因此需要处理大量不可信的用户输入（文件和 URL）。目前代码中使用了较多的黑名单防护（防穿越黑名单、防上传黑名单等），这些机制在攻防对抗中往往较为脆弱。此外，由于其代理获取文件的特性，SSRF 是一个显著的高危风险点。

**整体建议**:
1. **SSRF 防御**: 实施严格的 IP 黑白名单，禁止服务器去请求内网服务。
2. **依赖更新**: 立刻排查并升级存在已知高危 CVE 的组件（尤其是 XStream）。
3. **白名单策略**: 将所有基于黑名单的校验（文件上传、路径校验）替换为更为健壮的白名单校验和规范路径校验机制。
