<?php
const FILENAME = 'ide.php';
const USERNAME = 'admin';
const PASSWORD = 'ide-local-2026';
const PASSWORD_RESET_EMAIL = 'avazalijamal@gmail.com';
const PASSWORD_RESET_FROM = '';
const REMEMBER_COOKIE = 'ide_remember';
const REMEMBER_KEY = 'b56dfaac54676bcedf41c9af3617d8d66303267a8f0207977eaefd93c8473f7d';

function rememberCookieOptions(int $expires): array
{
    return [
        'expires' => $expires,
        'path' => $_SERVER['SCRIPT_NAME'] ?? '/' . rawurlencode(FILENAME),
        'secure' => in_array(strtolower($_SERVER['HTTPS'] ?? ''), ['on', '1'], true),
        'httponly' => true,
        'samesite' => 'Strict',
    ];
}

function readRememberedLogin(): ?array
{
    $cookie = $_COOKIE[REMEMBER_COOKIE] ?? null;
    if (!is_string($cookie) || strlen($cookie) > 4096 || !function_exists('openssl_decrypt')) {
        return null;
    }

    $bytes = base64_decode($cookie, true);
    if ($bytes === false || strlen($bytes) <= 28) {
        return null;
    }
    $clear = openssl_decrypt(substr($bytes, 28), 'aes-256-gcm', hex2bin(REMEMBER_KEY), OPENSSL_RAW_DATA,
        substr($bytes, 0, 12), substr($bytes, 12, 16));
    if ($clear === false) {
        return null;
    }
    $data = json_decode($clear, true);
    if (!is_array($data) || !is_int($data['expires'] ?? null) || $data['expires'] <= time()
        || !is_string($data['username'] ?? null) || !is_string($data['password'] ?? null)
        || !hash_equals(USERNAME, $data['username']) || !hash_equals(PASSWORD, $data['password'])) {
        return null;
    }
    return $data;
}

function saveRememberedLogin(string $username, string $password): void
{
    if (!function_exists('openssl_encrypt')) {
        return;
    }
    $expires = strtotime('+10 years');
    $iv = random_bytes(12);
    $tag = '';
    $data = json_encode(['username' => $username, 'password' => $password, 'expires' => $expires]);
    $encrypted = openssl_encrypt($data, 'aes-256-gcm', hex2bin(REMEMBER_KEY), OPENSSL_RAW_DATA, $iv, $tag);
    if ($encrypted !== false) {
        setcookie(REMEMBER_COOKIE, base64_encode($iv . $tag . $encrypted), rememberCookieOptions($expires));
    }
}

function passwordVersion(): string
{
    return hash_hmac('sha256', PASSWORD, REMEMBER_KEY);
}

function sendPasswordResetEmail(string $subject, string $body): bool
{
    if (!filter_var(PASSWORD_RESET_EMAIL, FILTER_VALIDATE_EMAIL)) {
        error_log('IDE password reset: PASSWORD_RESET_EMAIL is missing or invalid.');
        return false;
    }
    if (!function_exists('mail')) {
        error_log('IDE password reset: PHP mail() is unavailable.');
        return false;
    }
    $host = $_SERVER['HTTP_HOST'] ?? '';
    if (!preg_match('/^[a-z0-9][a-z0-9.-]*(?::[0-9]{1,5})?$/iD', $host)) {
        $host = 'IDE';
    }
    $headers = [
        'MIME-Version' => '1.0',
        'Content-Type' => 'text/plain; charset=UTF-8',
        'Content-Transfer-Encoding' => '8bit',
    ];
    $sender = PASSWORD_RESET_FROM !== '' ? PASSWORD_RESET_FROM : (string) ini_get('sendmail_from');
    if ($sender === '' && filter_var($_SERVER['SERVER_ADMIN'] ?? '', FILTER_VALIDATE_EMAIL)) {
        $sender = $_SERVER['SERVER_ADMIN'];
    }
    if ($sender !== '') {
        if (!filter_var($sender, FILTER_VALIDATE_EMAIL)) {
            error_log('IDE password reset: the configured sender address is invalid.');
            return false;
        }
        $headers['From'] = $sender;
    }

    set_error_handler(static function (int $severity, string $message): bool {
        error_log('IDE password reset: ' . $message);
        return true;
    }, E_WARNING);
    try {
        $accepted = mail(PASSWORD_RESET_EMAIL, $subject, "IDE: $host\r\n\r\n" . $body, $headers);
        if (!$accepted) {
            error_log('IDE password reset: the configured mail transport did not accept the message.');
        }
        return $accepted;
    } finally {
        restore_error_handler();
    }
}

function replaceLoginAndNotify(string $newUsername, string $newPassword): bool
{
    $file = __FILE__;
    $lockPath = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'ide-reset-' . hash_hmac('sha256', $file, REMEMBER_KEY) . '.lock';
    $lock = @fopen($lockPath, 'c+b');
    if ($lock === false) return false;
    $temporary = null;
    try {
        if (!flock($lock, LOCK_EX)) return false;
        $original = @file_get_contents($file);
        if ($original === false) return false;
        $updated = $original;
        foreach (['USERNAME' => [USERNAME, $newUsername], 'PASSWORD' => [PASSWORD, $newPassword]] as $name => [$current, $replacement]) {
            $currentLine = "const $name = " . var_export($current, true) . ';';
            $pattern = '/^' . preg_quote($currentLine, '/') . '(?=\r?$)/m';
            if (preg_match_all($pattern, $updated) !== 1) return false;
            $updated = preg_replace_callback($pattern,
                static fn() => "const $name = " . var_export($replacement, true) . ';', $updated, 1);
            if ($updated === null) return false;
        }
        $temporary = __DIR__ . DIRECTORY_SEPARATOR . '.ide-reset-' . bin2hex(random_bytes(16)) . '.php';
        $staged = @fopen($temporary, 'xb');
        if ($staged === false) {
            $temporary = null;
            return false;
        }
        $written = fwrite($staged, $updated);
        $closed = fclose($staged);
        if ($written !== strlen($updated) || !$closed) {
            return false;
        }
        if (DIRECTORY_SEPARATOR !== '\\' && !@chmod($temporary, fileperms($file) & 0777)) {
            return false;
        }
        if (!sendPasswordResetEmail('IDE password reset', "İstifadəçi adı: $newUsername\r\nYeni şifrə: $newPassword\r\n")) {
            return false;
        }
        if (@file_get_contents($file) !== $original) {
            return false;
        }
        if (!@rename($temporary, $file)) {
            if (DIRECTORY_SEPARATOR !== '\\') return false;
            $writable = @fopen($file, 'r+b');
            if ($writable === false) return false;
            try {
                if (!flock($writable, LOCK_EX) || stream_get_contents($writable) !== $original) {
                    return false;
                }
                rewind($writable);
                if (fwrite($writable, $updated) !== strlen($updated)
                    || !ftruncate($writable, strlen($updated)) || !fflush($writable)) {
                    rewind($writable);
                    fwrite($writable, $original);
                    ftruncate($writable, strlen($original));
                    fflush($writable);
                    return false;
                }
            } finally {
                fclose($writable);
            }
        }
        if (function_exists('opcache_invalidate')) {
            opcache_invalidate($file, true);
        }
        return true;
    } finally {
        if (is_string($temporary) && file_exists($temporary)) @unlink($temporary);
        fclose($lock);
    }
}

session_start([
    'use_strict_mode' => 1,
    'cookie_httponly' => true,
    'cookie_samesite' => 'Lax',
]);

header('Cache-Control: no-store');
$pageUrl = rawurlencode(FILENAME);
$error = '';
$_SESSION['csrf'] ??= bin2hex(random_bytes(32));
if (!empty($_SESSION['authenticated']) && !hash_equals(passwordVersion(), $_SESSION['auth_version'] ?? '')) {
    unset($_SESSION['authenticated'], $_SESSION['auth_version']);
}
$resetPage = ($_GET['rst'] ?? '') === 'resetpassword';
if ($resetPage) {
    header('X-Robots-Tag: noindex, nofollow');
    header('Referrer-Policy: no-referrer');
}
$resetMessage = '';
$rememberedLogin = empty($_SESSION['authenticated']) ? readRememberedLogin() : null;
$rememberSelected = $_SERVER['REQUEST_METHOD'] === 'POST'
    ? ($_POST['remember'] ?? '') === '1'
    : $rememberedLogin !== null;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $csrf = $_POST['csrf'] ?? '';
    if (!is_string($csrf) || !hash_equals($_SESSION['csrf'], $csrf)) {
        http_response_code(400);
        exit('Sorğu etibarsızdır. Səhifəni yeniləyin və yenidən cəhd edin.');
    }

    $action = $_POST['action'] ?? '';
    if ($resetPage && $action === 'send-reset-code') {
        $reset = $_SESSION['password_reset'] ?? [];
        if (($reset['sent'] ?? 0) > time() - 60) {
            $resetMessage = 'Yeni kod istəmək üçün bir dəqiqə gözləyin.';
        } else {
            $code = (string) random_int(10000000, 99999999);
            if (sendPasswordResetEmail('IDE password reset code', "Bərpa kodu: $code\r\nKod 15 dəqiqə etibarlıdır.\r\n")) {
                unset($_SESSION['password_reset_verified']);
                $_SESSION['password_reset'] = [
                    'hash' => hash_hmac('sha256', $code, REMEMBER_KEY),
                    'version' => passwordVersion(),
                    'sent' => time(),
                    'attempts' => 0,
                ];
                $resetMessage = 'Bərpa kodu poçt serverinə ötürüldü.';
            } else {
                $error = 'Bərpa kodunu göndərmək mümkün olmadı. E-poçt ünvanını və serverin poçt ayarlarını yoxlayın.';
            }
        }
    }
    if ($resetPage && $action === 'confirm-reset') {
        $reset = $_SESSION['password_reset'] ?? [];
        $code = $_POST['reset_code'] ?? '';
        if (($reset['sent'] ?? 0) <= time() - 900 || ($reset['version'] ?? '') !== passwordVersion()
            || ($reset['attempts'] ?? 0) >= 5) {
            unset($_SESSION['password_reset']);
            $error = 'Bərpa kodunun müddəti bitib və ya cəhd həddi dolub. Yeni kod istəyin.';
        } elseif (!is_string($code) || !preg_match('/^[0-9]{8}$/D', $code)
            || !hash_equals($reset['hash'], hash_hmac('sha256', $code, REMEMBER_KEY))) {
            $_SESSION['password_reset']['attempts']++;
            $error = 'Bərpa kodu yanlışdır.';
        } else {
            unset($_SESSION['password_reset']);
            $_SESSION['password_reset_verified'] = [
                'version' => passwordVersion(),
                'expires' => time() + 900,
            ];
            $resetMessage = 'Kod təsdiqləndi. Yeni şifrənizi yazın.';
        }
    }
    if ($resetPage && $action === 'save-reset-password') {
        $verified = $_SESSION['password_reset_verified'] ?? [];
        $newUsername = $_POST['new_username'] ?? null;
        $newPassword = $_POST['new_password'] ?? null;
        $confirmation = $_POST['confirm_password'] ?? null;
        if (($verified['expires'] ?? 0) <= time() || ($verified['version'] ?? '') !== passwordVersion()) {
            unset($_SESSION['password_reset_verified']);
            $error = 'Bərpa icazəsinin müddəti bitib. Yeni kod istəyin.';
        } elseif (!is_string($newUsername) || trim($newUsername) === '' || strlen($newUsername) > 128
            || preg_match('/[\x00-\x1f\x7f]/', $newUsername) || !preg_match('//u', $newUsername)) {
            $error = 'Boş olmayan və ən çox 128 baytlıq istifadəçi adı yazın.';
        } elseif (!is_string($newPassword) || $newPassword === '' || strlen($newPassword) > 256
            || preg_match('/[\x00-\x1f\x7f]/', $newPassword) || !preg_match('//u', $newPassword)) {
            $error = 'Boş olmayan və ən çox 256 baytlıq şifrə yazın.';
        } elseif (!is_string($confirmation) || !hash_equals($newPassword, $confirmation)) {
            $error = 'Yazdığınız şifrələr eyni deyil.';
        } elseif (hash_equals(PASSWORD, $newPassword)) {
            $error = 'Cari şifrədən fərqli şifrə yazın.';
        } else {
            if (replaceLoginAndNotify(trim($newUsername), $newPassword)) {
                $_SESSION = ['csrf' => bin2hex(random_bytes(32))];
                session_regenerate_id(true);
                setcookie(REMEMBER_COOKIE, '', rememberCookieOptions(time() - 3600));
                $resetMessage = 'Yeni istifadəçi adı və şifrə poçt serverinə ötürüldü.';
            } else {
                $error = 'Şifrə yenilənmədi. Poçt göndərişini və ' . FILENAME . ' üçün yazma icazəsini yoxlayın.';
            }
        }
    }
    if ($action === 'logout') {
        $_SESSION = [];
        session_regenerate_id(true);
        header('Location: ' . $pageUrl, true, 303);
        exit;
    }

    if ($action === 'login') {
        $username = $_POST['username'] ?? '';
        $password = $_POST['password'] ?? '';
        if ($rememberSelected && $password === '' && $rememberedLogin !== null
            && is_string($username) && hash_equals($rememberedLogin['username'], $username)) {
            $password = $rememberedLogin['password'];
        }

        if (is_string($username) && is_string($password)
            && hash_equals(USERNAME, $username) && hash_equals(PASSWORD, $password)) {
            if ($rememberSelected) {
                saveRememberedLogin($username, $password);
            } elseif (isset($_COOKIE[REMEMBER_COOKIE])) {
                setcookie(REMEMBER_COOKIE, '', rememberCookieOptions(time() - 3600));
            }
            session_regenerate_id(true);
            $_SESSION['authenticated'] = true;
            $_SESSION['auth_version'] = passwordVersion();
            $_SESSION['csrf'] = bin2hex(random_bytes(32));
            header('Location: ' . $pageUrl, true, 303);
            exit;
        }

        $error = 'İstifadəçi adı və ya şifrə yanlışdır.';
    }
}

$loggedIn = $_SESSION['authenticated'] ?? false;
$csrf = htmlspecialchars($_SESSION['csrf'], ENT_QUOTES, 'UTF-8');

$projectDirectory = __DIR__;
$root = $projectDirectory;
while (dirname($root) !== $root) {
    $root = dirname($root);
}
$prefix = rtrim($root, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR;
$initialFolder = str_replace(DIRECTORY_SEPARATOR, '/', substr($projectDirectory, strlen($prefix)));

function validFileName($name): bool
{
    if (!is_string($name) || $name === '' || $name === '.' || $name === '..'
        || strpbrk($name, "/\\:\0") !== false) {
        return false;
    }
    if (DIRECTORY_SEPARATOR === '\\') {
        return !preg_match('/[<>"|?*\x00-\x1f]|[ .]$/', $name)
            && !preg_match('/^(CON|PRN|AUX|NUL|COM[1-9¹²³]|LPT[1-9¹²³]) *(\.|$)/iu', $name);
    }
    return true;
}

function deleteDirectoryContents(string $directory): bool
{
    $entries = @scandir($directory);
    if ($entries === false) {
        return false;
    }

    foreach ($entries as $entry) {
        if ($entry === '.' || $entry === '..') {
            continue;
        }

        $path = $directory . DIRECTORY_SEPARATOR . $entry;
        if (is_link($path)) {
            if (!@unlink($path) && !@rmdir($path)) {
                return false;
            }
        } elseif (is_dir($path)) {
            $resolved = realpath($path);
            if ($resolved === false) {
                return false;
            }
            $samePath = DIRECTORY_SEPARATOR === '\\' ? strcasecmp($resolved, $path) === 0 : $resolved === $path;
            if (($samePath && !deleteDirectoryContents($path)) || !@rmdir($path)) {
                return false;
            }
        } elseif (!@unlink($path)) {
            return false;
        }
    }

    return true;
}

function transferPath($relative, string $root, string $prefix)
{
    if ($relative === '') {
        return $root;
    }
    if (!is_string($relative)) {
        return false;
    }
    $parts = explode('/', $relative);
    foreach ($parts as $part) {
        if (!validFileName($part)) {
            return false;
        }
    }
    $path = realpath($prefix . implode(DIRECTORY_SEPARATOR, $parts));
    return $path !== false && strncmp($path, $prefix, strlen($prefix)) === 0 ? $path : false;
}

function lockFileOperations()
{
    $lockPath = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'ide-files-' . hash_hmac('sha256', __FILE__, REMEMBER_KEY) . '.lock';
    $lock = @fopen($lockPath, 'c+b');
    if ($lock !== false && !flock($lock, LOCK_EX)) {
        fclose($lock);
        return false;
    }
    return $lock;
}

function terminalEvent(array $event): void
{
    echo json_encode($event, JSON_INVALID_UTF8_SUBSTITUTE) . "\n";
    flush();
}

function streamTerminalOutput(array $files, array &$offsets, int &$remaining): bool
{
    $truncated = false;
    foreach ($files as $channel => $path) {
        clearstatcache(true, $path);
        $size = filesize($path);
        while ($size !== false && $offsets[$channel] < $size && $remaining > 0) {
            $chunk = file_get_contents($path, false, null, $offsets[$channel], min(8192, $remaining));
            if ($chunk === false || $chunk === '') break;
            $length = strlen($chunk);
            $offsets[$channel] += $length;
            $remaining -= $length;
            terminalEvent(['channel' => $channel, 'data' => base64_encode($chunk)]);
        }
        $truncated = $truncated || ($size !== false && $size > $offsets[$channel]);
    }
    return $truncated;
}

if (isset($_GET['terminal'])) {
    header('Content-Type: application/json; charset=utf-8');
    if (!$loggedIn) {
        http_response_code(401);
        exit;
    }
    if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
        http_response_code(405);
        exit;
    }
    session_write_close();
    $directory = transferPath($_POST['folder'] ?? null, $root, $prefix);
    $cwd = $_POST['cwd'] ?? '';
    if (is_string($cwd) && $cwd !== '' && strpos($cwd, "\0") === false) {
        $directory = realpath($cwd);
    }
    $command = $_POST['command'] ?? null;
    if ($directory === false || !is_dir($directory) || !is_string($command)
        || trim($command) === '' || strpos($command, "\0") !== false) {
        http_response_code(400);
        exit;
    }

    $windows = DIRECTORY_SEPARATOR === '\\';
    $files = [
        'stdout' => tempnam(sys_get_temp_dir(), 'ide_term_'),
        'stderr' => tempnam(sys_get_temp_dir(), 'ide_err_'),
        'directory' => tempnam(sys_get_temp_dir(), 'ide_cwd_'),
    ];
    if (in_array(false, $files, true)) {
        foreach ($files as $path) {
            if ($path !== false) @unlink($path);
        }
        http_response_code(500);
        exit;
    }
    $cwdFile = $files['directory'];
    unset($files['directory']);
    $environment = array_merge(getenv(), ['IDE_TERMINAL_CWD_FILE' => $cwdFile]);
    $shell = $windows
        ? ['powershell.exe', '-NoLogo', '-NoProfile', '-NonInteractive', '-Command',
            '[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new(); try { & {' . "\n"
            . $command . "\n" . '} ; if ($?) { exit 0 }; if ($LASTEXITCODE) { exit $LASTEXITCODE }; exit 1 '
            . '} finally { [System.IO.File]::WriteAllText($env:IDE_TERMINAL_CWD_FILE, (Get-Location).ProviderPath) }']
        : ['/bin/sh', '-c', 'trap \'pwd -P > "$IDE_TERMINAL_CWD_FILE"\' EXIT' . "\n" . $command];
    $timeout = false;
    try {
        $process = @proc_open($shell, [
            0 => ['file', $windows ? 'NUL' : '/dev/null', 'r'],
            1 => ['file', $files['stdout'], 'w'],
            2 => ['file', $files['stderr'], 'w'],
        ], $pipes, $directory, $environment, ['bypass_shell' => true]);
        if (!is_resource($process)) {
            throw new RuntimeException();
        }

        @ini_set('zlib.output_compression', '0');
        while (ob_get_level() && @ob_end_flush()) {}
        header('Content-Type: application/x-ndjson; charset=utf-8');
        header('X-Accel-Buffering: no');
        @set_time_limit(310);
        terminalEvent(['cwd' => $directory]);

        $offsets = ['stdout' => 0, 'stderr' => 0];
        $remaining = 128 * 1024;
        $deadline = microtime(true) + 300;
        do {
            streamTerminalOutput($files, $offsets, $remaining);
            $status = proc_get_status($process);
            if (!$status['running']) break;
            if (microtime(true) >= $deadline) {
                $timeout = true;
                proc_terminate($process, 9);
                break;
            }
            usleep(100000);
        } while (true);
        $closedCode = proc_close($process);
        $newDirectory = rtrim((string) file_get_contents($cwdFile), "\r\n");
        terminalEvent([
            'cwd' => is_dir($newDirectory) ? $newDirectory : $directory,
            'truncated' => streamTerminalOutput($files, $offsets, $remaining),
            'timeout' => $timeout,
            'code' => $timeout ? null : ($status['exitcode'] >= 0 ? $status['exitcode'] : $closedCode),
        ]);
    } catch (Throwable $e) {
        if (headers_sent()) terminalEvent(['error' => true]);
        else http_response_code(500);
    } finally {
        foreach (array_merge($files, [$cwdFile]) as $path) @unlink($path);
    }
    exit;
}

function addDirectoryToZip(PharData $archive, string $directory, string $entry): void
{
    $archive->addEmptyDir($entry);
    foreach (new FilesystemIterator($directory) as $item) {
        $path = $item->getPathname();
        $resolved = $item->getRealPath();
        $samePath = $resolved !== false && (DIRECTORY_SEPARATOR === '\\'
            ? strcasecmp($resolved, $path) === 0 : $resolved === $path);
        if ($item->isLink() || !$samePath) {
            continue;
        }

        $child = $entry . '/' . $item->getFilename();
        if ($item->isDir()) {
            addDirectoryToZip($archive, $resolved, $child);
        } elseif ($item->isFile()) {
            $archive->addFile($resolved, $child);
        }
    }
}

if (isset($_GET['upload'])) {
    header('Content-Type: application/json; charset=utf-8');
    if (!$loggedIn || $_SERVER['REQUEST_METHOD'] !== 'POST') {
        http_response_code($loggedIn ? 405 : 401);
        exit;
    }
    $directory = transferPath($_POST['folder'] ?? null, $root, $prefix);
    $file = $_FILES['upload'] ?? [];
    $name = $file['name'] ?? null;
    $temp = $file['tmp_name'] ?? null;
    if ($directory === false || !is_dir($directory) || !validFileName($name)
        || ($file['error'] ?? null) !== UPLOAD_ERR_OK || !is_string($temp) || !is_uploaded_file($temp)) {
        http_response_code(400);
        exit;
    }
    $fileLock = lockFileOperations();
    if ($fileLock === false) {
        http_response_code(503);
        exit;
    }

    $destination = rtrim($directory, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR . $name;
    $input = @fopen($temp, 'rb');
    $output = $input === false ? false : @fopen($destination, 'xb');
    if ($output === false) {
        http_response_code(file_exists($destination) || is_link($destination) ? 409 : 403);
        exit;
    }

    $copied = stream_copy_to_stream($input, $output);
    fclose($input);
    $closed = fclose($output);
    if ($copied === false || $copied !== $file['size'] || !$closed) {
        @unlink($destination);
        http_response_code(500);
        exit;
    }
    echo json_encode(['ok' => true]);
    exit;
}

if (isset($_GET['download'])) {
    if (!$loggedIn) {
        http_response_code(401);
        exit;
    }
    session_write_close();
    $path = transferPath($_GET['download'], $root, $prefix);
    if ($path === false || !is_readable($path) || (!is_dir($path) && !is_file($path))) {
        http_response_code(404);
        exit('Endiriləcək fayl və ya qovluq əlçatan deyil.');
    }

    $name = $path === $root ? 'disk' : basename($path);
    $isDirectory = is_dir($path);
    $marker = false;
    $zipPath = null;
    try {
        if ($isDirectory) {
            $marker = tempnam(sys_get_temp_dir(), 'ide_zip_');
            if ($marker === false) throw new RuntimeException();
            $zipPath = $marker . '.zip';
            $archive = new PharData($zipPath);
            addDirectoryToZip($archive, $path, $name);
            unset($archive);
            $path = $zipPath;
            $name .= '.zip';
        }

        $stream = @fopen($path, 'rb');
        if ($stream === false) throw new RuntimeException();
        header('Content-Type: ' . ($isDirectory ? 'application/zip' : 'application/octet-stream'));
        header('X-Content-Type-Options: nosniff');
        header("Content-Disposition: attachment; filename=\"download" . ($isDirectory ? '.zip' : '') . "\"; filename*=UTF-8''" . rawurlencode($name));
        header('Content-Length: ' . fstat($stream)['size']);
        fpassthru($stream);
        fclose($stream);
    } catch (Throwable $e) {
        if (!headers_sent()) {
            http_response_code(500);
            header('Content-Type: text/plain; charset=utf-8');
            echo 'Endirməni hazırlamaq mümkün olmadı.';
        }
    } finally {
        unset($archive);
        if ($zipPath !== null) @unlink($zipPath);
        if ($marker !== false) @unlink($marker);
    }
    exit;
}

function extractZipEntries(Traversable $entries, string $destination): void
{
    foreach ($entries as $entry) {
        $name = $entry->getFilename();
        if (!validFileName($name) || $entry->isLink()) {
            throw new RuntimeException();
        }

        $target = $destination . DIRECTORY_SEPARATOR . $name;
        if ($entry->isDir()) {
            if (!@mkdir($target)) {
                throw new RuntimeException();
            }
            extractZipEntries(new FilesystemIterator($entry->getPathname()), $target);
        } elseif ($entry->isFile()) {
            $input = @fopen($entry->getPathname(), 'rb');
            $output = $input === false ? false : @fopen($target, 'xb');
            if ($output === false) {
                if ($input !== false) fclose($input);
                throw new RuntimeException();
            }
            $copied = stream_copy_to_stream($input, $output);
            fclose($input);
            $closed = fclose($output);
            if ($copied !== $entry->getSize() || !$closed) {
                throw new RuntimeException();
            }
        } else {
            throw new RuntimeException();
        }
    }
}

if (isset($_GET['manage'])) {
    header('Content-Type: application/json; charset=utf-8');
    if (!$loggedIn || $_SERVER['REQUEST_METHOD'] !== 'POST') {
        http_response_code($loggedIn ? 405 : 401);
        exit;
    }

    $action = $_POST['action'] ?? '';
    $relative = $_POST['path'] ?? null;
    $name = $_POST['name'] ?? null;
    $create = $action === 'create-file' || $action === 'create-folder';
    if (!is_string($relative) || (!$create && !in_array($action, ['rename', 'delete', 'extract-zip', 'move'], true))
        || (($create || $action === 'rename') && !validFileName($name))) {
        http_response_code(400);
        exit;
    }

    $parts = $relative === '' ? [] : explode('/', $relative);
    foreach ($parts as $part) {
        if (!validFileName($part)) {
            http_response_code(400);
            exit;
        }
    }
    if (!$create && $parts === []) {
        http_response_code(400);
        exit;
    }
    $fileLock = lockFileOperations();
    if ($fileLock === false) {
        http_response_code(503);
        exit;
    }

    $sourceName = $create ? null : array_pop($parts);
    $parent = $parts === [] ? $root : realpath($prefix . implode(DIRECTORY_SEPARATOR, $parts));
    if ($parent === false || !is_dir($parent)
        || ($parent !== $root && strncmp($parent, $prefix, strlen($prefix)) !== 0)) {
        http_response_code(404);
        exit;
    }

    $base = rtrim($parent, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR;
    $source = $sourceName === null ? null : $base . $sourceName;
    if ($action === 'move') {
        $targetFolder = $_POST['destination'] ?? null;
        $targetDirectory = transferPath($targetFolder, $root, $prefix);
        $sourceInfo = @lstat($source);
        if ($targetDirectory === false || !is_dir($targetDirectory) || $sourceInfo === false) {
            http_response_code(404);
            exit;
        }

        $targetBase = rtrim($targetDirectory, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR;
        $target = $targetBase . $sourceName;
        $windows = DIRECTORY_SEPARATOR === '\\';
        $samePath = $windows ? strcasecmp($source, $target) === 0 : $source === $target;
        $resolvedSource = realpath($source);
        if (is_dir($source) && !is_link($source) && $resolvedSource !== false) {
            $sourcePrefix = rtrim($resolvedSource, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR;
            $inside = $windows ? strncasecmp($targetBase, $sourcePrefix, strlen($sourcePrefix)) === 0
                : strncmp($targetBase, $sourcePrefix, strlen($sourcePrefix)) === 0;
            if ($inside) {
                http_response_code(400);
                echo json_encode(['error' => 'Qovluğu öz içinə və ya alt qovluğuna köçürmək olmaz.']);
                exit;
            }
        }

        if (!$samePath) {
            if (file_exists($target) || is_link($target)) {
                http_response_code(409);
                exit;
            }
            $targetInfo = @stat($targetDirectory);
            if ($targetInfo === false || $sourceInfo['dev'] !== $targetInfo['dev'] || !@rename($source, $target)) {
                http_response_code(403);
                echo json_encode(['error' => 'Köçürmək mümkün olmadı. Təyinat qovluğunun yazma icazəsini və diskini yoxlayın.']);
                exit;
            }
        }
        echo json_encode(['path' => $targetFolder === '' ? $sourceName : $targetFolder . '/' . $sourceName],
            JSON_INVALID_UTF8_SUBSTITUTE);
        exit;
    }
    if ($action === 'extract-zip') {
        $archivePath = transferPath($relative, $root, $prefix);
        $folderName = pathinfo($sourceName, PATHINFO_FILENAME);
        if (strtolower(pathinfo($sourceName, PATHINFO_EXTENSION)) !== 'zip'
            || $archivePath === false || !is_file($archivePath) || !validFileName($folderName)) {
            http_response_code(400);
            exit;
        }

        $target = $base . $folderName;
        if (!@mkdir($target)) {
            http_response_code(file_exists($target) || is_link($target) ? 409 : 403);
            exit;
        }
        try {
            $archive = new PharData($archivePath);
            if (!$archive->isFileFormat(Phar::ZIP)) {
                throw new RuntimeException();
            }
            extractZipEntries($archive, $target);
            $parts[] = $folderName;
            echo json_encode(['path' => implode('/', $parts)], JSON_INVALID_UTF8_SUBSTITUTE);
        } catch (Throwable $e) {
            deleteDirectoryContents($target);
            @rmdir($target);
            http_response_code(422);
            echo json_encode(['error' => 'ZIP arxivini çıxarmaq mümkün olmadı.']);
        }
        exit;
    }
    $destination = $action === 'delete' ? null : $base . $name;
    if ($source !== null && !file_exists($source) && !is_link($source)) {
        http_response_code(404);
        exit;
    }

    if ($destination !== null && (file_exists($destination) || is_link($destination))) {
        $caseOnly = $action === 'rename' && DIRECTORY_SEPARATOR === '\\'
            && strcasecmp($sourceName, $name) === 0 && !in_array($name, @scandir($parent) ?: [], true);
        if (!$caseOnly && $source !== $destination) {
            http_response_code(409);
            exit;
        }
    }

    switch ($action) {
        case 'create-file':
            $handle = @fopen($destination, 'xb');
            $success = $handle !== false && fclose($handle);
            break;
        case 'create-folder':
            $success = @mkdir($destination);
            break;
        case 'rename':
            $success = $source === $destination || @rename($source, $destination);
            break;
        case 'delete':
            if (is_dir($source) && !is_link($source)) {
                $resolved = realpath($source);
                $samePath = $resolved !== false && (DIRECTORY_SEPARATOR === '\\'
                    ? strcasecmp($resolved, $source) === 0 : $resolved === $source);
                $success = @rmdir($source);
                if (!$success && $samePath && count(@scandir($source) ?: []) > 2) {
                    if (($_POST['recursive'] ?? '') !== '1') {
                        http_response_code(409);
                        echo json_encode(['code' => 'directory-not-empty']);
                        exit;
                    }
                    $success = deleteDirectoryContents($source) && @rmdir($source);
                    if (!$success) {
                        http_response_code(403);
                        echo json_encode(['error' => 'Silmə tamamlanmadı. Qovluqdakı bəzi fayllar artıq silinmiş ola bilər.']);
                        exit;
                    }
                }
            } else {
                $success = @unlink($source) || (is_link($source) && @rmdir($source));
            }
            break;
    }
    if (!$success) {
        http_response_code(403);
        exit;
    }
    echo json_encode(['ok' => true]);
    exit;
}

if (isset($_GET['file'])) {
    if (!$loggedIn) {
        http_response_code(401);
        exit;
    }
    header('X-Content-Type-Options: nosniff');
    session_write_close();

    $file = $_GET['file'];
    $segments = is_string($file) ? explode('/', $file) : [''];
    foreach ($segments as $segment) {
        if ($segment === '' || $segment === '.' || $segment === '..' || strpbrk($segment, "\\:\0") !== false) {
            http_response_code(404);
            exit;
        }
    }
    $path = realpath($prefix . implode(DIRECTORY_SEPARATOR, $segments));
    if ($path === false || strncmp($path, $prefix, strlen($prefix)) !== 0 || !is_file($path) || !is_readable($path)) {
        http_response_code(404);
        exit;
    }

    $extension = strtolower(pathinfo($path, PATHINFO_EXTENSION));
    $media = [
        'png' => 'image/png', 'jpg' => 'image/jpeg', 'jpeg' => 'image/jpeg',
        'gif' => 'image/gif', 'webp' => 'image/webp', 'avif' => 'image/avif',
        'bmp' => 'image/bmp', 'ico' => 'image/x-icon', 'svg' => 'image/svg+xml',
        'mp4' => 'video/mp4', 'webm' => 'video/webm', 'ogv' => 'video/ogg', 'mov' => 'video/quicktime',
        'mp3' => 'audio/mpeg',
    ];
    $mime = $media[$extension] ?? null;
    if (isset($_GET['preview']) && $mime !== null && $_SERVER['REQUEST_METHOD'] === 'GET') {
        $stream = @fopen($path, 'rb');
        if ($stream === false) {
            http_response_code(404);
            exit;
        }
        $size = fstat($stream)['size'];
        $start = 0;
        $end = $size - 1;
        $range = $_SERVER['HTTP_RANGE'] ?? '';
        if ($range !== '' && preg_match('/^bytes=(\d*)-(\d*)$/D', $range, $matches)) {
            if ($matches[1] !== '') {
                $start = (int) $matches[1];
                $end = $matches[2] === '' ? $end : min($end, (int) $matches[2]);
            } elseif ($matches[2] !== '') {
                $start = max(0, $size - (int) $matches[2]);
            } else {
                $start = $size;
            }
            if ($start > $end) {
                http_response_code(416);
                header("Content-Range: bytes */$size");
                exit;
            }
            http_response_code(206);
            header("Content-Range: bytes $start-$end/$size");
        }
        header('Content-Type: ' . $mime);
        header("Content-Security-Policy: sandbox; default-src 'none'");
        header('Accept-Ranges: bytes');
        $remaining = $end - $start + 1;
        header('Content-Length: ' . $remaining);
        fseek($stream, $start);
        while ($remaining > 0 && !feof($stream) && !connection_aborted()) {
            $chunk = fread($stream, min($remaining, 65536));
            if ($chunk === false || $chunk === '') break;
            echo $chunk;
            $remaining -= strlen($chunk);
        }
        fclose($stream);
        exit;
    }

    header('Content-Type: application/json; charset=utf-8');
    if ($mime !== null) {
        if ($_SERVER['REQUEST_METHOD'] === 'POST') {
            http_response_code(415);
            exit;
        }
        echo json_encode(['type' => explode('/', $mime)[0]]);
        exit;
    }

    $limit = 2 * 1024 * 1024;
    $contents = @file_get_contents($path, false, null, 0, $limit + 1);
    if ($contents === false || strlen($contents) > $limit
        || strpos($contents, "\0") !== false || !preg_match('//u', $contents)) {
        http_response_code(415);
        exit;
    }

    if ($_SERVER['REQUEST_METHOD'] === 'POST') {
        $updated = $_POST['contents'] ?? null;
        if (($_POST['action'] ?? '') !== 'save' || !is_string($updated) || strlen($updated) > $limit
            || strpos($updated, "\0") !== false || !preg_match('//u', $updated)) {
            http_response_code(400);
            exit;
        }

        $handle = @fopen($path, 'r+b');
        if ($handle === false || !flock($handle, LOCK_EX)) {
            http_response_code(403);
            exit;
        }
        $current = stream_get_contents($handle, $limit + 1);
        if ($current === false || hash('sha256', $current) !== ($_POST['version'] ?? null)) {
            http_response_code(409);
            exit;
        }
        rewind($handle);
        if (fwrite($handle, $updated) !== strlen($updated) || !ftruncate($handle, strlen($updated)) || !fflush($handle)) {
            rewind($handle);
            fwrite($handle, $current);
            ftruncate($handle, strlen($current));
            fflush($handle);
            http_response_code(500);
            exit;
        }
        fclose($handle);
        echo json_encode(['version' => hash('sha256', $updated)]);
        exit;
    }

    echo json_encode(['type' => 'text', 'contents' => $contents, 'version' => hash('sha256', $contents)]);
    exit;
}

if (isset($_GET['folder'])) {
    header('Content-Type: application/json; charset=utf-8');
    if (!$loggedIn) {
        http_response_code(401);
        exit;
    }
    session_write_close();

    $folder = $_GET['folder'];
    $segments = $folder === '' ? [] : explode('/', is_string($folder) ? $folder : '/');
    foreach ($segments as $segment) {
        if ($segment === '' || $segment === '.' || $segment === '..'
            || strpbrk($segment, "\\:\0") !== false) {
            http_response_code(404);
            exit;
        }

    }
    $directory = $folder === '' ? $root : realpath($prefix . implode(DIRECTORY_SEPARATOR, $segments));
    if ($directory === false || !is_dir($directory)
        || strncmp($directory, $prefix, strlen($prefix)) !== 0) {
        http_response_code(404);
        exit;
    }

    $names = @scandir($directory);
    if ($names === false) {
        http_response_code(404);
        exit;
    }

    $folders = [];
    $files = [];
    foreach ($names as $name) {
        if ($name === '.' || $name === '..') {
            continue;
        }
        $path = rtrim($directory, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR . $name;
        if (is_dir($path)) {
            $target = realpath($path);
            if ($target !== false && strncmp($target, $prefix, strlen($prefix)) === 0) {
                $folders[] = ['name' => $name, 'folder' => true];
            }
        } elseif (is_file($path)) {
            $files[] = ['name' => $name, 'folder' => false];
        }
    }
    echo json_encode(array_merge($folders, $files), JSON_INVALID_UTF8_SUBSTITUTE);
    exit;
}
function ideIcon(string $name): string
{
    return '<svg class="icon" aria-hidden="true" focusable="false"><use href="#icon-' . $name . '"></use></svg>';
}
?>
<!doctype html>
<html lang="az">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title><?= $loggedIn ? 'IDE səhifəsi' : 'Giriş' ?></title>
    <style>
        :root {
            color-scheme: dark;
            --canvas: #10151d;
            --panel: #151d28;
            --bar: #192331;
            --raised: #202e40;
            --hover: #26374b;
            --line: #2d3b4d;
            --text: #e5edf6;
            --muted: #a2b2c5;
            --accent: #71e0bf;
            --accent-ink: #10241f;
            --active: #1c3b3a;
            --danger: #ff9d9f;
            --mono: Consolas, "Courier New", monospace;
            font: 14px/1.45 system-ui, "Segoe UI", sans-serif;
        }

        body { margin: 0; color: var(--text); background: var(--canvas); }
        button, input { font: inherit; }
        button { cursor: pointer; }
        button:disabled { cursor: default; }
        :focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
        [hidden] { display: none !important; }
        [role="alert"] { color: var(--danger); }

        main { width: min(25rem, calc(100% - 2rem)); box-sizing: border-box; margin: clamp(2rem, 14vh, 8rem) auto; padding: clamp(1.35rem, 5vw, 2.4rem); background: var(--panel); border: 1px solid var(--line); border-top: 3px solid var(--accent); border-radius: 1rem; box-shadow: 0 24px 70px #0005; }
        main h1 { margin: 0 0 1.35rem; font-size: 1.8rem; letter-spacing: -.03em; }
        main label { display: block; margin-bottom: 1rem; color: var(--muted); font-weight: 600; }
        main input { display: block; box-sizing: border-box; width: 100%; margin-top: .35rem; padding: .7rem .8rem; border: 1px solid var(--line); border-radius: .45rem; background: var(--canvas); color: var(--text); }
        main .remember-option { display: flex; align-items: center; gap: .55rem; width: fit-content; cursor: pointer; }
        main .remember-option input { width: 1rem; height: 1rem; margin: 0; padding: 0; accent-color: var(--accent); }
        #remembered-password-hint { display: block; margin-top: .3rem; color: var(--accent); font-size: .8rem; font-weight: 400; }
        main button { justify-content: center; width: 100%; margin-top: .35rem; }
        main a { color: var(--accent); }
        .reset-link { margin: .85rem 0 0; }
        .reset-form + .reset-form { margin-top: 1rem; }

        .ide-shell { display: flex; flex-direction: column; height: 100vh; height: 100dvh; }
        .ide-header { flex: none; display: flex; justify-content: space-between; align-items: center; min-height: 3.1rem; padding: .45rem 1rem; background: var(--bar); border-bottom: 1px solid var(--line); }
        .ide-header h1 { display: flex; gap: .65rem; align-items: center; margin: 0; font-size: 1rem; font-weight: 700; letter-spacing: .02em; }
        .ide-header h1::before { content: ""; width: .65rem; height: .65rem; border: 2px solid var(--accent); border-radius: .2rem; transform: rotate(-12deg); }

        .ide-layout { flex: 1; min-height: 0; display: grid; grid-template-columns: clamp(min(8rem, 35%), var(--sidebar-width, min(26vw, 19rem)), 54%) .4rem minmax(0, 1fr); }
        .explorer { display: flex; flex-direction: column; min-width: 0; min-height: 0; background: var(--panel); }
        .explorer-header { padding: .9rem .85rem .75rem; border-bottom: 1px solid var(--line); }
        .explorer h2, .terminal h2 { margin: 0; color: var(--muted); font-size: .78rem; font-weight: 700; letter-spacing: .075em; text-transform: uppercase; }
        .explorer h2 { margin-bottom: .7rem; }
        .navigation { display: flex; flex-wrap: wrap; gap: .35rem; }
        .navigation button { padding: .3rem .48rem; }
        .move-controls { display: flex; flex-wrap: wrap; gap: .35rem; margin-top: .65rem; }
        #move-source { flex-basis: 100%; color: var(--accent); overflow-wrap: anywhere; font-size: .82rem; }
        #folder-error { margin: .55rem 0 0; font-size: .85rem; }

        .tree, .tree ul { list-style: none; margin: 0; }
        .tree { flex: 1; min-height: 0; overflow: auto; padding: .55rem .55rem .8rem; }
        .tree ul { margin-left: .631rem; padding-left: .48rem; border-left: 1px solid var(--line); }
        .tree li { min-width: 0; }
        .tree button { display: flex; align-items: flex-start; gap: .42rem; width: 100%; min-width: 0; padding: .35rem .4rem; border: 0; border-radius: .35rem; background: transparent; color: var(--text); text-align: left; }
        .tree button:hover { background: var(--hover); }
        .tree button:focus-visible { outline-offset: -2px; }
        .tree [aria-current="location"] { background: var(--active); color: #baf8e6; }
        .tree-name { min-width: 0; overflow-wrap: anywhere; }
        .tree .icon { margin-top: .15em; }
        .tree .icon-chevron { width: .7em; color: var(--muted); }
        .tree .icon-chevron.is-expanded { transform: rotate(90deg); }
        .tree .file-indent { flex: 0 0 .7em; }
        .tree .icon-folder { color: #f2c884; }
        .tree .icon-php { color: #c6b0ff; }
        .tree .icon-html { color: #ff9a78; }
        .tree .icon-css { color: #80bdff; }
        .tree .icon-js { color: #f5d96f; }
        .tree .icon-ts { color: #8eb9ff; }
        .tree .icon-json { color: #c9e982; }
        .tree .icon-markdown { color: #dce8f6; }
        .tree .icon-sql { color: #ffb875; }
        .tree .icon-python { color: #7cddca; }
        .tree .icon-shell { color: #a7e39c; }
        .tree .icon-config { color: #b2c3da; }
        .tree .icon-xml { color: #f0a3cd; }
        .tree .icon-media { color: #d2afff; }
        .tree .icon-archive { color: var(--accent); }
        .tree .icon-file { color: var(--muted); }

        .icon-library { position: absolute; width: 0; height: 0; overflow: hidden; }
        .icon { display: inline-block; flex: none; width: 1.1em; height: 1.1em; vertical-align: -.15em; fill: none; stroke: currentColor; stroke-width: 1.65; stroke-linecap: round; stroke-linejoin: round; }
        .icon-button { display: inline-flex; align-items: center; gap: .42em; padding: .42rem .65rem; border: 1px solid var(--line); border-radius: .4rem; background: var(--raised); color: var(--text); font-size: .86rem; font-weight: 600; }
        .icon-button:hover:not(:disabled) { background: var(--hover); border-color: #506480; }
        .icon-button:disabled { color: #8a9bb0; background: var(--panel); }
        #save-file:not(:disabled), main button { color: var(--accent-ink); background: var(--accent); border-color: var(--accent); }
        #save-file:not(:disabled):hover, main button:hover { color: var(--accent-ink); background: #a0f4db; border-color: #a0f4db; }

        .editor { display: flex; flex-direction: column; min-width: 0; min-height: 0; }
        .editor-toolbar { display: flex; flex: none; gap: .75rem; align-items: center; justify-content: space-between; min-height: 2.6rem; padding: .65rem .9rem; background: var(--panel); border-bottom: 1px solid var(--line); }
        .editor-location { min-width: 0; }
        #file-name { display: block; font-weight: 650; overflow-wrap: anywhere; }
        #folder-path { margin: .15rem 0 0; color: var(--muted); overflow-wrap: anywhere; font: .8rem/1.4 var(--mono); }
        .editor-content { flex: 1; min-height: 0; overflow: auto; padding: .9rem; background: var(--canvas); }
        .editor-content:has(#file-editor[hidden]):has(#file-preview:empty) { background-image: radial-gradient(ellipse at 50% 25%, #182637 0%, transparent 70%); }
        #file-status, #upload-status { width: fit-content; max-width: 100%; box-sizing: border-box; margin: 0 0 .65rem; padding: .42rem .65rem; background: var(--raised); border-left: 2px solid var(--accent); border-radius: .3rem; color: var(--text); font-size: .85rem; }
        .code-editor { position: relative; }
        #file-editor, #code-colors { box-sizing: border-box; padding: .9rem; font: .95rem/1.55 var(--mono); tab-size: 4; letter-spacing: normal; white-space: pre; }
        #file-editor { position: relative; display: block; width: 100%; min-height: 65vh; margin: 0; resize: vertical; border: 1px solid var(--line); border-radius: .55rem; color: var(--text); background: #121b27; }
        #file-editor:focus-visible { outline-offset: 0; }
        #code-color-layer { position: absolute; inset: 1px; overflow: hidden; pointer-events: none; border-radius: .5rem; background: #121b27; }
        #code-colors { margin: 0; width: max-content; min-width: 100%; }
        #file-editor.is-colored { color: transparent; caret-color: var(--accent); background: transparent; }
        #file-editor.is-colored::selection { color: transparent; background: #79cffa55; }
        .code-comment { color: #9aadc0; }
        .code-string { color: #b1dfa0; }
        .code-number { color: #f3bf8d; }
        .code-keyword { color: #d4adff; }
        .code-variable { color: #8fc7ff; }
        .code-tag { color: #f7a3b5; }
        #file-preview img, #file-preview video { display: block; max-width: 100%; max-height: 75vh; border-radius: .55rem; }
        #file-preview audio { display: block; max-width: 100%; }

        .terminal { display: flex; flex-direction: column; flex: 0 1 var(--terminal-height, 32%); min-height: min(7.25rem, 34%); max-height: 74%; background: #0c1118; }
        .terminal h2 { padding: .55rem .9rem; background: var(--panel); border-bottom: 1px solid var(--line); }
        #terminal-directory { margin-left: .65rem; color: var(--muted); font: .8rem var(--mono); letter-spacing: normal; text-transform: none; overflow-wrap: anywhere; }
        .terminal-screen { flex: 1; min-height: 0; overflow: auto; padding: .65rem .9rem; font: .87rem/1.5 var(--mono); }
        .terminal pre { margin: 0; font: inherit; white-space: pre-wrap; overflow-wrap: anywhere; }
        .terminal-line { display: flex; align-items: baseline; gap: .65ch; }
        .terminal-chevron { color: var(--accent); }
        #terminal-command { flex: 1; min-width: 0; white-space: pre-wrap; overflow-wrap: anywhere; caret-color: var(--accent); outline: none; }
        .terminal-line:focus-within { background: #131f2a; }
        #terminal-command[aria-disabled="true"] { opacity: .55; }

        .panel-divider { position: relative; z-index: 1; touch-action: none; background: var(--line); }
        .panel-divider:hover, .panel-divider:focus-visible, .panel-divider.is-dragging { background: var(--accent); outline: none; }
        .panel-divider[aria-orientation="vertical"] { cursor: col-resize; }
        .panel-divider[aria-orientation="horizontal"] { flex: 0 0 .4rem; cursor: row-resize; }
        .ide-shell.is-resizing { user-select: none; }
        .ide-shell.is-resizing-columns, .ide-shell.is-resizing-columns * { cursor: col-resize !important; }
        .ide-shell.is-resizing-rows, .ide-shell.is-resizing-rows * { cursor: row-resize !important; }
        .tree, .editor-content, .terminal-screen, #file-editor { scrollbar-width: thin; scrollbar-color: #50647c transparent; }

        .context-menu { position: fixed; z-index: 5; max-width: calc(100vw - 1rem); padding: .3rem; border: 1px solid #405470; border-radius: .55rem; background: var(--raised); box-shadow: 0 .6rem 1.65rem #0008; }
        .context-menu .icon-button { display: flex; width: 100%; padding: .5rem .65rem; border: 0; background: none; text-align: left; }
        .context-menu .icon-button:hover, .context-menu .icon-button:focus-visible { background: var(--hover); }
        .context-menu [data-action="delete"] { color: var(--danger); }
        .file-actions { position: relative; display: flex; flex-wrap: wrap; gap: .35rem; justify-content: flex-end; }
        #download-menu { right: 0; top: calc(100% + .35rem); position: absolute; width: max-content; max-width: min(19rem, 62vw); }

        @media (max-width: 680px) {
            .ide-header { padding-inline: .65rem; }
            .explorer-header { padding-inline: .5rem; }
            .tree { padding-inline: .25rem; }
            .tree ul { margin-left: .3rem; padding-left: .25rem; }
            .editor-toolbar { align-items: flex-start; flex-direction: column; gap: .5rem; padding: .5rem .6rem; }
            .file-actions { justify-content: flex-start; width: 100%; }
            #download-menu { right: auto; left: 0; }
            .editor-content, .terminal-screen { padding: .55rem; }
            .terminal h2 { padding-inline: .55rem; }
        }
    </style>
</head>
<body>
<svg class="icon-library" xmlns="http://www.w3.org/2000/svg" aria-hidden="true" focusable="false">
    <symbol id="icon-back" viewBox="0 0 24 24"><path d="M19 12H5m6-6-6 6 6 6"/></symbol>
    <symbol id="icon-forward" viewBox="0 0 24 24"><path d="M5 12h14m-6-6 6 6-6 6"/></symbol>
    <symbol id="icon-up" viewBox="0 0 24 24"><path d="M12 19V5m-6 6 6-6 6 6"/></symbol>
    <symbol id="icon-chevron" viewBox="0 0 24 24"><path d="m9 5 7 7-7 7"/></symbol>
    <symbol id="icon-folder" viewBox="0 0 24 24"><path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2Z"/></symbol>
    <symbol id="icon-folder-open" viewBox="0 0 24 24"><path d="M3 18V7a2 2 0 0 1 2-2h4l2 2h7a2 2 0 0 1 2 2v1M3 18l3-8h15a1 1 0 0 1 1 1.4l-2.5 6.4a2 2 0 0 1-1.9 1.2H4a1 1 0 0 1-1-1Z"/></symbol>
    <symbol id="icon-file" viewBox="0 0 24 24"><path d="M6 3h8l4 4v13a1 1 0 0 1-1 1H6a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1Zm7 0v5h5M8 12h7m-7 4h5"/></symbol>
    <symbol id="icon-php" viewBox="0 0 24 24"><ellipse cx="12" cy="12" rx="10" ry="6.5"/><path d="m5 15 1.2-5h1.6a1.4 1.4 0 0 1 0 2.8H5.6m4.7 1.1 1-4.8m-.5 2.5h1.6l-.45 2.3m2.7 1.1 1.2-5h1.6a1.4 1.4 0 0 1 0 2.8h-2.3" stroke-width="1.3"/></symbol>
    <symbol id="icon-html" viewBox="0 0 24 24"><path d="M3.5 3h17L19 19l-7 2-7-2L3.5 3Zm6 5-3 3 3 3m5-6 3 3-3 3m-2-7-1 8"/></symbol>
    <symbol id="icon-css" viewBox="0 0 24 24"><path d="M3.5 3h17L19 19l-7 2-7-2L3.5 3ZM8 7h8l-.4 3.5H9m.2 3h6l-.3 3-2.9.9-2.6-.8"/></symbol>
    <symbol id="icon-js" viewBox="0 0 24 24"><rect x="3" y="3" width="18" height="18" rx="3"/><path d="M10 8v7a2 2 0 0 1-4 0m12-6a3 3 0 0 0-2.3-1c-2 0-2.7 2.2-1 3.2l1.7 1c2 1.2 1.4 3.8-.7 3.8a3.3 3.3 0 0 1-2.5-1.1"/></symbol>
    <symbol id="icon-ts" viewBox="0 0 24 24"><rect x="3" y="3" width="18" height="18" rx="3"/><path d="M6 8h6m-3 0v8m9-7a3 3 0 0 0-2.3-1c-2 0-2.7 2.2-1 3.2l1.7 1c2 1.2 1.4 3.8-.7 3.8a3.3 3.3 0 0 1-2.5-1.1"/></symbol>
    <symbol id="icon-json" viewBox="0 0 24 24"><path d="M9 4H7a2 2 0 0 0-2 2v3a3 3 0 0 1-3 3 3 3 0 0 1 3 3v3a2 2 0 0 0 2 2h2m6-16h2a2 2 0 0 1 2 2v3a3 3 0 0 0 3 3 3 3 0 0 0-3 3v3a2 2 0 0 1-2 2h-2m-5-8h.01M14 12h.01"/></symbol>
    <symbol id="icon-markdown" viewBox="0 0 24 24"><rect x="2" y="5" width="20" height="14" rx="2"/><path d="M5 15V9l3 3 3-3v6m6-6v6m-2-2 2 2 2-2"/></symbol>
    <symbol id="icon-sql" viewBox="0 0 24 24"><ellipse cx="12" cy="6" rx="8" ry="3"/><path d="M4 6v12c0 1.7 3.6 3 8 3s8-1.3 8-3V6M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3"/></symbol>
    <symbol id="icon-python" viewBox="0 0 24 24"><path d="M5 12a3 3 0 0 1-3-3V7a3 3 0 0 1 3-3h5V2h4a3 3 0 0 1 3 3v4a3 3 0 0 1-3 3h-4a3 3 0 0 0-3 3v3a3 3 0 0 0 3 3h4v-2h5a3 3 0 0 0 3-3v-2a3 3 0 0 0-3-3M10 6h.01M14 17h.01"/></symbol>
    <symbol id="icon-shell" viewBox="0 0 24 24"><rect x="2" y="4" width="20" height="16" rx="3"/><path d="m6 9 3 3-3 3m6 0h5"/></symbol>
    <symbol id="icon-config" viewBox="0 0 24 24"><path d="M4 6h16M4 12h16M4 18h16"/><circle cx="9" cy="6" r="2" fill="var(--panel)"/><circle cx="15" cy="12" r="2" fill="var(--panel)"/><circle cx="9" cy="18" r="2" fill="var(--panel)"/></symbol>
    <symbol id="icon-xml" viewBox="0 0 24 24"><path d="m7 7-5 5 5 5m10-10 5 5-5 5m-7-8 4 6m0-6-4 6"/></symbol>
    <symbol id="icon-image" viewBox="0 0 24 24"><rect x="3" y="4" width="18" height="16" rx="2"/><circle cx="8.5" cy="9" r="1.5"/><path d="m4 17 5-5 3 3 4-4 5 5"/></symbol>
    <symbol id="icon-video" viewBox="0 0 24 24"><rect x="3" y="4" width="18" height="16" rx="2"/><path d="m10 8 6 4-6 4Z"/></symbol>
    <symbol id="icon-audio" viewBox="0 0 24 24"><path d="M9 18V6l11-2v12M9 18c0 1.1-1.3 2-3 2s-3-.9-3-2 1.3-2 3-2 3 .9 3 2Zm11-2c0 1.1-1.3 2-3 2s-3-.9-3-2 1.3-2 3-2 3 .9 3 2Z"/></symbol>
    <symbol id="icon-archive" viewBox="0 0 24 24"><path d="M6 3h8l4 4v13a1 1 0 0 1-1 1H6a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1Zm7 0v5h5M10 5h1m-1 3h1m-1 3h1"/><rect x="9" y="14" width="3" height="3" rx=".4"/></symbol>
    <symbol id="icon-save" viewBox="0 0 24 24"><path d="M5 3h12l4 4v12a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2Zm2 0v6h9V3M7 21v-8h10v8"/></symbol>
    <symbol id="icon-upload" viewBox="0 0 24 24"><path d="M12 16V4m-4 4 4-4 4 4M4 15v4a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1v-4"/></symbol>
    <symbol id="icon-download" viewBox="0 0 24 24"><path d="M12 4v12m-4-4 4 4 4-4M4 16v3a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1v-3"/></symbol>
    <symbol id="icon-file-add" viewBox="0 0 24 24"><path d="M6 3h8l4 4v13a1 1 0 0 1-1 1H6a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1Zm7 0v5h5m-6 3v6m-3-3h6"/></symbol>
    <symbol id="icon-folder-add" viewBox="0 0 24 24"><path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2Zm9 3v6m-3-3h6"/></symbol>
    <symbol id="icon-edit" viewBox="0 0 24 24"><path d="m4 20 5-1 11-11a1.4 1.4 0 0 0 0-2l-2-2a1.4 1.4 0 0 0-2 0L5 15Zm10-14 4 4"/></symbol>
    <symbol id="icon-move" viewBox="0 0 24 24"><path d="M4 11V7a2 2 0 0 1 2-2h3l2 2h7a2 2 0 0 1 2 2v2M4 15h16m-4-4 4 4-4 4"/></symbol>
    <symbol id="icon-delete" viewBox="0 0 24 24"><path d="M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13m-8 4v5m4-5v5"/></symbol>
    <symbol id="icon-login" viewBox="0 0 24 24"><path d="M12 4h7a1 1 0 0 1 1 1v14a1 1 0 0 1-1 1h-7M3 12h12m-4-4 4 4-4 4"/></symbol>
    <symbol id="icon-logout" viewBox="0 0 24 24"><path d="M12 4H5a1 1 0 0 0-1 1v14a1 1 0 0 0 1 1h7m-3-8h12m-4-4 4 4-4 4"/></symbol>
</svg>
<?php if ($resetPage): ?>
    <main>
        <h1>Şifrəni bərpa et</h1>
        <?php if ($error !== ''): ?><p role="alert"><?= htmlspecialchars($error, ENT_QUOTES, 'UTF-8') ?></p><?php endif; ?>
        <?php if ($resetMessage !== ''): ?><p role="status"><?= htmlspecialchars($resetMessage, ENT_QUOTES, 'UTF-8') ?></p><?php endif; ?>
        <?php if (($_SESSION['password_reset_verified']['expires'] ?? 0) > time()
            && ($_SESSION['password_reset_verified']['version'] ?? '') === passwordVersion()): ?>
            <form class="reset-form" method="post" action="<?= $pageUrl ?>?rst=resetpassword">
                <input type="hidden" name="csrf" value="<?= $csrf ?>">
                <label>İstifadəçi adı
                    <input name="new_username" autocomplete="username" maxlength="128"
                        value="<?= htmlspecialchars(is_string($_POST['new_username'] ?? null) ? $_POST['new_username'] : USERNAME, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?>" required>
                </label>
                <label>Yeni şifrə
                    <input type="password" name="new_password" autocomplete="new-password" maxlength="256" required>
                </label>
                <label>Yeni şifrəni təkrar yaz
                    <input type="password" name="confirm_password" autocomplete="new-password" maxlength="256" required>
                </label>
                <button class="icon-button" type="submit" name="action" value="save-reset-password">Şifrəni yenilə</button>
            </form>
        <?php elseif (isset($_SESSION['password_reset'])): ?>
            <form class="reset-form" method="post" action="<?= $pageUrl ?>?rst=resetpassword">
                <input type="hidden" name="csrf" value="<?= $csrf ?>">
                <label>Bərpa kodu
                    <input name="reset_code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{8}" maxlength="8" required>
                </label>
                <button class="icon-button" type="submit" name="action" value="confirm-reset">Kodu təsdiqlə</button>
            </form>
        <?php endif; ?>
        <form class="reset-form" method="post" action="<?= $pageUrl ?>?rst=resetpassword">
            <input type="hidden" name="csrf" value="<?= $csrf ?>">
            <button class="icon-button" type="submit" name="action" value="send-reset-code">Bərpa kodunu göndər</button>
        </form>
        <p class="reset-link"><a href="<?= $pageUrl ?>">Girişə qayıt</a></p>
    </main>
<?php elseif ($loggedIn): ?>
<div class="ide-shell">
    <header class="ide-header">
        <h1>IDE səhifəsi</h1>
        <form method="post" action="<?= $pageUrl ?>">
            <input type="hidden" name="csrf" value="<?= $csrf ?>">
            <button class="icon-button" type="submit" name="action" value="logout"><?= ideIcon('logout') ?>Çıxış et</button>
        </form>
    </header>
    <div class="ide-layout">
        <aside class="explorer" id="explorer-panel" aria-labelledby="explorer-title">
          <div class="explorer-header">
            <h2 id="explorer-title">Fayllar və qovluqlar</h2>
            <div class="navigation">
                <button class="icon-button" id="back" type="button" disabled><?= ideIcon('back') ?>Geri</button>
                <button class="icon-button" id="forward" type="button" disabled><?= ideIcon('forward') ?>İrəli</button>
                <button class="icon-button" id="up" type="button" disabled><?= ideIcon('up') ?>Üst qovluq</button>
            </div>
            <div id="move-controls" class="move-controls" hidden>
                <span id="move-source" role="status"></span>
                <button class="icon-button" id="move-here" type="button"><?= ideIcon('move') ?>Bura köçür</button>
                <button class="icon-button" id="cancel-move" type="button">Ləğv et</button>
            </div>
            <p id="folder-error" role="alert" hidden></p>
          </div>
            <ul id="file-tree" class="tree"></ul>
        </aside>
        <div class="panel-divider" id="sidebar-divider" role="separator" aria-label="Sol panelin eni" aria-controls="explorer-panel" aria-orientation="vertical" tabindex="0"></div>
        <section class="editor" aria-label="Fayl redaktoru">
            <div class="editor-toolbar">
                <div class="editor-location">
                    <strong id="file-name" hidden></strong>
                    <p id="folder-path" aria-live="polite">/</p>
                </div>
                <div class="file-actions">
                    <button class="icon-button" id="save-file" type="button" aria-keyshortcuts="Control+S Meta+S" title="Ctrl+S / ⌘S" hidden><?= ideIcon('save') ?>Saxla</button>
                    <button class="icon-button" id="upload-file" type="button" disabled><?= ideIcon('upload') ?>Upload</button>
                    <input id="upload-input" type="file" hidden>
                    <button class="icon-button" id="download-file" type="button" aria-controls="download-menu" aria-expanded="false" disabled><?= ideIcon('download') ?>Download</button>
                    <div id="download-menu" class="context-menu" hidden>
                        <button class="icon-button" id="download-open-file" type="button"><?= ideIcon('file') ?>Açıq faylı endir</button>
                        <button class="icon-button" id="download-folder" type="button"><?= ideIcon('archive') ?>Cari qovluğu ZIP kimi endir</button>
                    </div>
                </div>
            </div>
            <div class="editor-content">
                <p id="file-status" role="status" hidden></p>
                <p id="upload-status" role="status" hidden></p>
                <div class="code-editor">
                    <div id="code-color-layer" aria-hidden="true" hidden><pre id="code-colors"></pre></div>
                    <textarea id="file-editor" aria-label="Faylın məzmunu" spellcheck="false" wrap="off" hidden></textarea>
                </div>
                <div id="file-preview"></div>
            </div>
            <div class="panel-divider" id="terminal-divider" role="separator" aria-label="Terminalın hündürlüyü" aria-controls="terminal-panel" aria-orientation="horizontal" tabindex="0"></div>
            <section class="terminal" id="terminal-panel" aria-labelledby="terminal-title">
                <h2 id="terminal-title">Terminal <span id="terminal-directory"></span></h2>
                <div class="terminal-screen" id="terminal-screen">
                    <pre id="terminal-output" role="log" aria-label="Terminal çıxışı"></pre>
                    <div class="terminal-line">
                        <span class="terminal-chevron" aria-hidden="true">&gt;</span>
                        <span id="terminal-command" role="textbox" aria-label="Terminal komandası" aria-disabled="true" tabindex="0" contenteditable="false" spellcheck="false"></span>
                    </div>
                </div>
            </section>
        </section>
    </div>
</div>
    <div id="context-menu" class="context-menu" role="group" aria-label="Fayl və qovluq əməliyyatları" hidden>
        <button class="icon-button" type="button" data-action="create-file"><?= ideIcon('file-add') ?>Yeni fayl</button>
        <button class="icon-button" type="button" data-action="create-folder"><?= ideIcon('folder-add') ?>Yeni qovluq</button>
        <button class="icon-button" type="button" data-action="rename"><?= ideIcon('edit') ?>Adını dəyiş</button>
        <button class="icon-button" type="button" data-action="mark-move"><?= ideIcon('move') ?>Köçür</button>
        <button class="icon-button" type="button" data-action="paste-move"><?= ideIcon('move') ?>Bura köçür</button>
        <button class="icon-button" type="button" data-action="extract-zip"><?= ideIcon('archive') ?>ZIP-dən çıxar</button>
        <button class="icon-button" type="button" data-action="delete"><?= ideIcon('delete') ?>Sil</button>
    </div>
    <script>
        const pageUrl = <?= json_encode($pageUrl) ?>;
        const tree = document.getElementById('file-tree');
        const pathLabel = document.getElementById('folder-path');
        const folderError = document.getElementById('folder-error');
        const back = document.getElementById('back');
        const forward = document.getElementById('forward');
        const up = document.getElementById('up');
        const rootPath = <?= json_encode(str_replace(DIRECTORY_SEPARATOR, '/', $prefix), JSON_HEX_TAG | JSON_INVALID_UTF8_SUBSTITUTE) ?>;
        const initialFolder = <?= json_encode($initialFolder, JSON_HEX_TAG | JSON_INVALID_UTF8_SUBSTITUTE) ?>;
        const visits = [initialFolder];
        let position = 0;
        let request = 0;
        let fileRequest = 0;
        let openedFile = null;
        const fileName = document.getElementById('file-name');
        const fileStatus = document.getElementById('file-status');
        const fileEditor = document.getElementById('file-editor');
        const colorLayer = document.getElementById('code-color-layer');
        const codeColors = document.getElementById('code-colors');
        const filePreview = document.getElementById('file-preview');
        const saveFile = document.getElementById('save-file');
        const csrf = <?= json_encode($csrf) ?>;
        const shellLayout = document.querySelector('.ide-shell');
        const workspaceLayout = document.querySelector('.ide-layout');
        const editorLayout = document.querySelector('.editor');
        const explorerPanel = document.getElementById('explorer-panel');
        const terminalPanel = document.getElementById('terminal-panel');

        function makeDivider(id, panel, container, property, columns) {
            const divider = document.getElementById(id);
            const coordinate = event => columns ? event.clientX : event.clientY;
            const panelSize = () => columns ? panel.offsetWidth : panel.offsetHeight;
            const containerSize = () => columns ? container.clientWidth : container.clientHeight;
            const updateValue = () => {
                const total = containerSize();
                if (total) divider.setAttribute('aria-valuenow', String(Math.round(panelSize() * 100 / total)));
            };
            const setSize = size => {
                const total = containerSize();
                const minimum = columns ? Math.min(128, total * .35) : Math.min(116, total * .34);
                const maximum = total * (columns ? .54 : .74);
                container.style.setProperty(property, Math.max(minimum, Math.min(size, maximum)) + 'px');
                updateValue();
            };
            const direction = columns ? 1 : -1;
            const resizeClass = columns ? 'is-resizing-columns' : 'is-resizing-rows';
            let drag = null;

            divider.addEventListener('pointerdown', event => {
                if (!event.isPrimary || event.button !== 0) return;
                event.preventDefault();
                divider.focus();
                divider.setPointerCapture(event.pointerId);
                drag = { position: coordinate(event), size: panelSize() };
                divider.classList.add('is-dragging');
                shellLayout.classList.add('is-resizing', resizeClass);
            });
            divider.addEventListener('pointermove', event => {
                if (drag && divider.hasPointerCapture(event.pointerId)) {
                    setSize(drag.size + direction * (coordinate(event) - drag.position));
                }
            });
            divider.addEventListener('lostpointercapture', () => {
                drag = null;
                divider.classList.remove('is-dragging');
                shellLayout.classList.remove('is-resizing', resizeClass);
            });
            divider.addEventListener('keydown', event => {
                const previous = columns ? 'ArrowLeft' : 'ArrowUp';
                const next = columns ? 'ArrowRight' : 'ArrowDown';
                if (event.key !== previous && event.key !== next) return;
                event.preventDefault();
                setSize(panelSize() + (event.key === next ? 16 : -16) * direction);
            });
            new ResizeObserver(updateValue).observe(panel);
            updateValue();
        }

        makeDivider('sidebar-divider', explorerPanel, workspaceLayout, '--sidebar-width', true);
        makeDivider('terminal-divider', terminalPanel, editorLayout, '--terminal-height', false);
        const terminalScreen = document.getElementById('terminal-screen');
        const terminalCommand = document.getElementById('terminal-command');
        const terminalOutput = document.getElementById('terminal-output');
        const terminalDirectoryLabel = document.getElementById('terminal-directory');
        let terminalBusy = false;
        let terminalDirectory = '';
        const terminalHistory = [];
        let terminalHistoryPosition = 0;

        function setTerminalReady(ready) {
            terminalCommand.contentEditable = ready ? 'plaintext-only' : 'false';
            terminalCommand.setAttribute('aria-disabled', String(!ready));
        }

        function writeTerminal(text) {
            terminalOutput.append(document.createTextNode(text));
            terminalScreen.scrollTop = terminalScreen.scrollHeight;
        }

        terminalScreen.addEventListener('click', event => {
            if (event.target === terminalScreen || event.target.classList.contains('terminal-chevron')) {
                terminalCommand.focus();
            }
        });
        terminalCommand.addEventListener('keydown', async event => {
            if (event.isComposing || terminalBusy || !terminalCommand.isContentEditable) return;
            if (event.key === 'ArrowUp' || event.key === 'ArrowDown') {
                event.preventDefault();
                terminalHistoryPosition = Math.max(0, Math.min(terminalHistory.length,
                    terminalHistoryPosition + (event.key === 'ArrowUp' ? -1 : 1)));
                terminalCommand.textContent = terminalHistory[terminalHistoryPosition] ?? '';
                window.getSelection().collapse(terminalCommand, terminalCommand.childNodes.length);
                return;
            }
            if (event.key !== 'Enter') return;
            event.preventDefault();
            const command = terminalCommand.innerText;
            if (!command.trim()) return;
            const folder = visits[position];
            terminalHistory.push(command);
            terminalHistoryPosition = terminalHistory.length;
            terminalCommand.textContent = '';
            if (/^(clear|cls)$/i.test(command.trim())) {
                terminalOutput.replaceChildren();
                return;
            }
            terminalBusy = true;
            setTerminalReady(false);
            writeTerminal((terminalDirectory || rootPath + folder) + '> ' + command + '\n');
            const lines = document.createTextNode('');
            const currentLine = document.createTextNode('');
            terminalOutput.append(lines, currentLine);
            let overwrite = false;
            function displayChunk(text) {
                for (const part of text.split(/(\r\n|\r|\n)/)) {
                    if (part === '\r') {
                        overwrite = true;
                    } else if (part === '\n' || part === '\r\n') {
                        lines.appendData(currentLine.data + '\n');
                        currentLine.data = '';
                        overwrite = false;
                    } else if (part) {
                        if (overwrite) currentLine.data = '';
                        currentLine.appendData(part);
                        overwrite = false;
                    }
                }
                terminalScreen.scrollTop = terminalScreen.scrollHeight;
            }
            try {
                const response = await fetch(pageUrl + '?terminal=1', {
                    method: 'POST',
                    body: new URLSearchParams({ csrf, folder, command, cwd: terminalDirectory })
                });
                if (response.status === 401) return window.location.replace(pageUrl);
                if (!response.ok || !response.body) throw new Error();

                const reader = response.body.getReader();
                const eventDecoder = new TextDecoder();
                const outputDecoders = { stdout: new TextDecoder(), stderr: new TextDecoder() };
                let pending = '';
                let result;
                while (true) {
                    const { value, done } = await reader.read();
                    pending += eventDecoder.decode(value, { stream: !done });
                    const events = pending.split('\n');
                    pending = events.pop();
                    for (const event of events) {
                        if (!event) continue;
                        const message = JSON.parse(event);
                        if (message.error) throw new Error();
                        if (message.cwd) {
                            terminalDirectory = message.cwd;
                            terminalDirectoryLabel.textContent = terminalDirectory;
                        }
                        if (message.channel) {
                            const bytes = Uint8Array.from(atob(message.data), char => char.charCodeAt(0));
                            displayChunk(outputDecoders[message.channel].decode(bytes, { stream: true }));
                        }
                        if ('code' in message) result = message;
                    }
                    if (done) break;
                }
                for (const decoder of Object.values(outputDecoders)) displayChunk(decoder.decode());
                if (currentLine.data) writeTerminal('\n');
                if (!result) throw new Error();
                if (result.truncated) writeTerminal('Çıxış 128 KB həddində kəsildi.\n');
                writeTerminal(result.timeout ? 'Vaxt həddi bitdi.\n\n' : 'Çıxış kodu: ' + result.code + '\n\n');
            } catch {
                writeTerminal('Komandanı icra etmək mümkün olmadı.\n\n');
            } finally {
                terminalBusy = false;
                setTerminalReady(true);
                if (document.activeElement === document.body || terminalScreen.contains(document.activeElement)) {
                    terminalCommand.focus();
                }
            }
        });
        const uploadButton = document.getElementById('upload-file');
        const uploadInput = document.getElementById('upload-input');
        const uploadStatus = document.getElementById('upload-status');
        const downloadButton = document.getElementById('download-file');
        const downloadMenu = document.getElementById('download-menu');
        const downloadOpenFile = document.getElementById('download-open-file');
        let uploadFolder = '';

        uploadButton.addEventListener('click', () => {
            uploadFolder = visits[position];
            uploadInput.click();
        });
        uploadInput.addEventListener('change', async () => {
            const file = uploadInput.files[0];
            if (!file) return;
            uploadInput.value = '';
            const folder = uploadFolder;
            uploadButton.disabled = true;
            uploadStatus.hidden = false;
            uploadStatus.textContent = 'Fayl yüklənir…';
            try {
                const body = new FormData();
                body.set('csrf', csrf);
                body.set('folder', folder);
                body.set('upload', file);
                const status = await new Promise((resolve, reject) => {
                    const request = new XMLHttpRequest();
                    request.open('POST', pageUrl + '?upload=1');
                    request.upload.addEventListener('progress', event => {
                        if (event.lengthComputable) {
                            uploadStatus.textContent = 'Fayl yüklənir… ' + Math.round(event.loaded * 100 / event.total) + '%';
                        }
                    });
                    request.addEventListener('load', () => resolve(request.status));
                    request.addEventListener('error', reject);
                    request.addEventListener('abort', reject);
                    request.send(body);
                });
                if (status === 401) return window.location.replace(pageUrl);
                if (status === 409) {
                    uploadStatus.textContent = 'Bu adda fayl və ya qovluq artıq var.';
                    return;
                }
                if (status < 200 || status >= 300) throw new Error();
                uploadStatus.textContent = '“' + file.name + '” yükləndi.';
                if (visits[position] === folder) await showFolder(folder);
            } catch {
                uploadStatus.textContent = 'Faylı yükləmək mümkün olmadı. Fayl ölçüsünü və qovluğun yazma icazəsini yoxlayın.';
            } finally {
                uploadButton.disabled = false;
            }
        });

        function closeDownloadMenu() {
            downloadMenu.hidden = true;
            downloadButton.setAttribute('aria-expanded', 'false');
        }
        downloadButton.addEventListener('click', () => {
            if (!downloadMenu.hidden) return closeDownloadMenu();
            downloadOpenFile.hidden = activePath === null;
            downloadMenu.hidden = false;
            downloadButton.setAttribute('aria-expanded', 'true');
        });
        document.addEventListener('click', event => {
            if (!downloadMenu.contains(event.target) && !downloadButton.contains(event.target)) closeDownloadMenu();
        });
        document.addEventListener('keydown', event => {
            if (event.key === 'Escape') closeDownloadMenu();
        });
        function download(path) {
            closeDownloadMenu();
            window.location.assign(pageUrl + '?download=' + encodeURIComponent(path));
        }
        downloadOpenFile.addEventListener('click', () => {
            if (activePath !== null) download(activePath);
        });
        document.getElementById('download-folder').addEventListener('click', () => download(visits[position]));
        const contextMenu = document.getElementById('context-menu');
        const moveControls = document.getElementById('move-controls');
        const moveSourceLabel = document.getElementById('move-source');
        const moveHere = document.getElementById('move-here');
        let moveSelection = null;
        let menuTarget;
        let managing = false;

        function setMoveSelection(selection) {
            moveSelection = selection;
            moveControls.hidden = selection === null;
            moveSourceLabel.textContent = selection ? 'Köçürüləcək: ' + selection.path : '';
        }

        async function moveInto(destinationFolder) {
            if (!moveSelection || managing) return;
            await runFileOperation('move', moveSelection.path, moveSelection.folder, destinationFolder);
        }

        moveHere.addEventListener('click', () => moveInto(visits[position]));
        document.getElementById('cancel-move').addEventListener('click', () => {
            if (!managing) setMoveSelection(null);
        });

        function showMenu(event, path, folder) {
            event.preventDefault();
            const anchor = event.currentTarget.getBoundingClientRect();
            menuTarget = { path, folder };
            for (const button of contextMenu.querySelectorAll('button')) {
                const action = button.dataset.action;
                if (action === 'paste-move') {
                    button.hidden = !folder || moveSelection === null;
                } else if (action.startsWith('create-')) {
                    button.hidden = !folder;
                } else if (action === 'extract-zip') {
                    button.hidden = folder || !/\.zip$/i.test(path);
                } else {
                    button.hidden = path === '';
                }
            }
            contextMenu.hidden = false;
            contextMenu.style.left = Math.max(0, Math.min(event.clientX || anchor.left, innerWidth - contextMenu.offsetWidth)) + 'px';
            contextMenu.style.top = Math.max(0, Math.min(event.clientY || anchor.bottom, innerHeight - contextMenu.offsetHeight)) + 'px';
            contextMenu.querySelector('button:not([hidden])').focus();
        }

        tree.addEventListener('contextmenu', event => showMenu(event, visits[position], true));
        document.addEventListener('pointerdown', event => {
            if (!contextMenu.contains(event.target)) contextMenu.hidden = true;
        });
        document.addEventListener('keydown', event => {
            if (event.key === 'Escape') contextMenu.hidden = true;
        });
        tree.addEventListener('scroll', () => { contextMenu.hidden = true; });

        function isWithin(path, parent) {
            return path === parent || path.startsWith(parent + '/');
        }

        contextMenu.addEventListener('click', async event => {
            const action = event.target.closest('button[data-action]')?.dataset.action;
            if (!action || !menuTarget || managing) return;
            contextMenu.hidden = true;

            const { path, folder } = menuTarget;
            if (action === 'mark-move') {
                setMoveSelection({ path, folder });
                return;
            }
            if (action === 'paste-move') {
                await moveInto(path);
                return;
            }
            await runFileOperation(action, path, folder);
        });

        async function runFileOperation(action, path, folder, destination = '') {
            const oldName = path.split('/').pop();
            const create = action.startsWith('create-');
            const extract = action === 'extract-zip';
            const move = action === 'move';
            const relocates = move || action === 'rename';
            let name = '';
            if (action === 'delete') {
                if (!window.confirm('“' + oldName + '” həmişəlik silinsin?')) return;
            } else if (!extract && !move) {
                const prompt = action === 'rename' ? 'Yeni ad' : (action === 'create-folder' ? 'Qovluğun adı' : 'Faylın adı');
                name = window.prompt(prompt, action === 'rename' ? oldName : '');
                if (name === null || name === '' || action === 'rename' && name === oldName) return;
            }

            const affectsOpenFile = !create && !extract && activePath !== null && isWithin(activePath, path);
            if (affectsOpenFile && openedFile?.saving) {
                window.alert('Faylın saxlanması bitdikdən sonra yenidən cəhd edin.');
                return;
            }
            if (affectsOpenFile && action === 'delete' && openedFile && fileEditor.value !== openedFile.saved
                && !window.confirm('Bu faylda saxlanmamış dəyişikliklər də silinəcək. Davam edilsin?')) return;

            managing = true;
            try {
                const sendOperation = recursive => fetch(pageUrl + '?manage=1', {
                    method: 'POST',
                    body: new URLSearchParams({ action, csrf, path, name, recursive, destination })
                });
                let response = await sendOperation('0');
                if (action === 'delete' && response.status === 409) {
                    const details = await response.clone().json().catch(() => ({}));
                    if (details.code === 'directory-not-empty') {
                        if (!window.confirm('“' + oldName + '” qovluğu boş deyil. İçindəki bütün fayl və qovluqlar həmişəlik silinsin?')) return;
                        response = await sendOperation('1');
                        if (response.status === 403) await showFolder(visits[position]);
                    }
                }
                if (response.status === 401) return window.location.replace(pageUrl);
                if (!response.ok) {
                    const details = await response.json().catch(() => ({}));
                    const message = response.status === 409 ? 'Bu adda fayl və ya qovluq artıq var.'
                        : response.status === 400 ? 'Fayl və ya qovluq adı etibarsızdır.'
                        : 'Əməliyyatı yerinə yetirmək mümkün olmadı.';
                    window.alert(details.error || message);
                    return;
                }

                if (extract) {
                    const result = await response.json();
                    await showFolder(result.path);
                    return;
                }
                const parent = parentOf(path);
                const renamed = move ? (await response.json()).path : (parent ? parent + '/' + name : name);
                const current = visits[position];
                let next = move ? destination : current;
                if (folder && !create && isWithin(current, path)) {
                    next = relocates ? renamed + current.slice(path.length) : parent;
                }
                if (folder && relocates) {
                    visits.forEach((visit, index) => {
                        if (isWithin(visit, path)) visits[index] = renamed + visit.slice(path.length);
                    });
                } else if (folder && action === 'delete') {
                    for (let index = visits.length - 1; index >= 0; index--) {
                        if (isWithin(visits[index], path)) {
                            visits.splice(index, 1);
                            if (index <= position) position--;
                        }
                    }
                }
                if (move) {
                    setMoveSelection(null);
                } else if (moveSelection && isWithin(moveSelection.path, path)) {
                    if (action === 'rename') {
                        setMoveSelection({ ...moveSelection, path: renamed + moveSelection.path.slice(path.length) });
                    } else if (action === 'delete') {
                        setMoveSelection(null);
                    }
                }
                if (affectsOpenFile && relocates) {
                    const newPath = renamed + activePath.slice(path.length);
                    if (openedFile) {
                        openedFile.path = newPath;
                        showFileName(newPath);
                    } else {
                        openFile(newPath, true);
                    }
                } else if (affectsOpenFile && action === 'delete') {
                    ++fileRequest;
                    activePath = openedFile = null;
                    fileName.hidden = fileEditor.hidden = saveFile.hidden = true;
                    hideCodeColors();
                    filePreview.replaceChildren();
                    fileStatusText('');
                }
                const createdPath = path ? path + '/' + name : name;
                if (action === 'create-folder') {
                    await showFolder(createdPath);
                } else if (action === 'create-file') {
                    await showFolder(path);
                    await openFile(createdPath, true);
                } else {
                    await showFolder(next);
                }
            } catch {
                window.alert('Əməliyyatı yerinə yetirmək mümkün olmadı.');
            } finally {
                managing = false;
            }
        }

        function fileStatusText(message) {
            fileStatus.textContent = message;
            fileStatus.hidden = message === '';
        }

        function fileUrl(path) {
            return pageUrl + '?file=' + encodeURIComponent(path);
        }

        let activePath = null;

        const colorRules = {
            comment: /\/\*[\s\S]*?(?:\*\/|$)|\/\/[^\n]*/.source,
            blockComment: /\/\*[\s\S]*?(?:\*\/|$)/.source,
            markupComment: /<!--[\s\S]*?(?:-->|$)/.source,
            string: /"(?:\\[\s\S]|[^"\\])*"?|'(?:\\[\s\S]|[^'\\])*'?/.source,
            template: /\x60(?:\\[\s\S]|[^\x60\\])*\x60?/.source,
            tag: /<\?(?:php|=)?|\?>|<!doctype\b|<\/?[a-z][\w:-]*(?=\s|\/?>)|\/?>/.source,
            attribute: /[a-z_:][\w:.-]*(?=\s*=)/.source,
            phpVariable: /\$[a-z_]\w*/.source,
            number: /\b(?:0x[\da-f]+|0b[01]+|\d+(?:\.\d+)?(?:e[+-]?\d+)?)\b/.source,
            color: /#[\da-f]{3,8}\b/.source,
            cssProperty: /(?:--)?[a-z][\w-]*(?=\s*:)|@[a-z][\w-]*/.source,
            phpKeyword: /\b(?:abstract|array|as|break|case|catch|class|const|continue|declare|default|do|echo|else|elseif|empty|enum|exit|extends|false|final|finally|fn|for|foreach|function|global|if|implements|include|include_once|instanceof|interface|isset|match|namespace|new|null|private|protected|public|readonly|require|require_once|return|self|static|switch|throw|trait|true|try|use|var|while|yield)\b/.source,
            jsKeyword: /\b(?:async|await|break|case|catch|class|const|continue|debugger|default|delete|do|else|export|extends|false|finally|for|function|if|import|in|instanceof|let|new|null|of|return|static|super|switch|this|throw|true|try|typeof|undefined|var|void|while|yield)\b/.source,
            jsonKeyword: /\b(?:true|false|null)\b/.source
        };

        function tokenPattern(parts, insensitive = false) {
            return new RegExp(parts.map(([type, rules]) =>
                '(?<' + type + '>' + rules.map(rule => colorRules[rule]).join('|') + ')'
            ).join('|'), insensitive ? 'gi' : 'g');
        }

        const markupTokens = tokenPattern([
            ['comment', ['markupComment']], ['string', ['string']],
            ['tag', ['tag']], ['variable', ['attribute']]
        ], true);
        const scriptTokens = tokenPattern([
            ['comment', ['comment']], ['string', ['string', 'template']],
            ['number', ['number']], ['keyword', ['jsKeyword']]
        ]);
        const languageTokens = {
            php: tokenPattern([
                ['comment', ['comment', 'markupComment']], ['string', ['string', 'template']],
                ['tag', ['tag']], ['variable', ['phpVariable']], ['number', ['number']],
                ['keyword', ['phpKeyword']]
            ], true),
            html: markupTokens,
            htm: markupTokens,
            xml: markupTokens,
            js: scriptTokens,
            mjs: scriptTokens,
            cjs: scriptTokens,
            css: tokenPattern([
                ['comment', ['blockComment']], ['string', ['string']], ['variable', ['cssProperty']],
                ['number', ['color', 'number']]
            ], true),
            json: tokenPattern([
                ['string', ['string']], ['number', ['number']], ['keyword', ['jsonKeyword']]
            ])
        };
        let colorFrame = 0;

        function syncCodeScroll() {
            codeColors.style.transform = 'translate(' + -fileEditor.scrollLeft + 'px,' + -fileEditor.scrollTop + 'px)';
        }

        function hideCodeColors() {
            colorLayer.hidden = true;
            fileEditor.classList.remove('is-colored');
            codeColors.replaceChildren();
        }

        function scheduleCodeColors() {
            cancelAnimationFrame(colorFrame);
            colorFrame = requestAnimationFrame(() => {
                const extension = activePath?.split('/').pop().split('.').pop().toLowerCase();
                const pattern = Object.hasOwn(languageTokens, extension) ? languageTokens[extension] : null;
                const source = fileEditor.value;
                if (fileEditor.hidden || !pattern || source.length > 250000) {
                    hideCodeColors();
                    return;
                }

                const colorContent = document.createDocumentFragment();
                let cursor = 0;
                pattern.lastIndex = 0;
                for (const token of source.matchAll(pattern)) {
                    if (token.index > cursor) colorContent.append(source.slice(cursor, token.index));
                    const type = Object.keys(token.groups).find(key => token.groups[key] !== undefined);
                    const span = document.createElement('span');
                    span.className = 'code-' + type;
                    span.textContent = token[0];
                    colorContent.append(span);
                    cursor = token.index + token[0].length;
                }
                colorContent.append(source.slice(cursor) + '\n');
                codeColors.replaceChildren(colorContent);
                colorLayer.hidden = false;
                fileEditor.classList.add('is-colored');
                syncCodeScroll();
            });
        }

        fileEditor.addEventListener('scroll', syncCodeScroll);

        function showFileName(path) {
            activePath = path;
            fileName.textContent = path.split('/').pop();
            fileName.title = rootPath + path;
            fileName.hidden = false;
            scheduleCodeColors();
        }

        async function openFile(path, fromFileOperation = false) {
            if (openedFile?.saving || managing && !fromFileOperation) return;
            if (openedFile && fileEditor.value !== openedFile.saved
                && !window.confirm('Saxlanmamış dəyişikliklər var. Başqa fayl açılsın?')) return;

            const currentRequest = ++fileRequest;
            openedFile = null;
            showFileName(path);
            fileEditor.hidden = true;
            hideCodeColors();
            saveFile.hidden = true;
            filePreview.replaceChildren();
            fileStatusText('Fayl açılır…');
            try {
                const response = await fetch(fileUrl(path));
                if (response.status === 401) return window.location.replace(pageUrl);
                if (response.status === 415) {
                    if (currentRequest === fileRequest) fileStatusText('Bu faylın formatı və ya ölçüsü dəstəklənmir.');
                    return;
                }
                if (!response.ok) throw new Error();
                const file = await response.json();
                if (currentRequest !== fileRequest) return;
                fileStatusText('');

                if (file.type === 'text') {
                    fileEditor.value = file.contents;
                    const lineEnding = file.contents.includes('\r\n') ? '\r\n' : (file.contents.includes('\r') ? '\r' : '\n');
                    openedFile = { path, version: file.version, saved: fileEditor.value, lineEnding, saving: false };
                    fileEditor.hidden = false;
                    saveFile.hidden = false;
                    saveFile.disabled = true;
                    scheduleCodeColors();
                    fileEditor.focus();
                    return;
                }

                const preview = document.createElement(file.type === 'image' ? 'img' : file.type);
                if (file.type === 'image') preview.alt = path.split('/').pop();
                else preview.controls = true;
                preview.addEventListener('error', () => {
                    if (currentRequest === fileRequest) fileStatusText('Brauzer bu faylı göstərə bilmir.');
                });
                preview.src = fileUrl(path) + '&preview=1';
                filePreview.append(preview);
            } catch {
                if (currentRequest === fileRequest) fileStatusText('Faylı açmaq mümkün olmadı.');
            }
        }

        fileEditor.addEventListener('input', () => {
            if (openedFile) saveFile.disabled = openedFile.saving || fileEditor.value === openedFile.saved;
            scheduleCodeColors();
        });

        document.addEventListener('keydown', event => {
            if ((!event.ctrlKey && !event.metaKey) || event.altKey || event.shiftKey
                || event.key.toLowerCase() !== 's' || !openedFile) return;
            event.preventDefault();
            if (!event.repeat) saveFile.click();
        });

        saveFile.addEventListener('click', async () => {
            const file = openedFile;
            if (!file || file.saving || managing || fileEditor.value === file.saved) return;
            const value = fileEditor.value;
            file.saving = true;
            saveFile.disabled = true;
            fileStatusText('Saxlanılır…');
            try {
                const response = await fetch(fileUrl(file.path), {
                    method: 'POST',
                    body: new URLSearchParams({
                        action: 'save', csrf, version: file.version,
                        contents: value.replaceAll('\n', file.lineEnding)
                    })
                });
                if (response.status === 401) {
                    fileStatusText('Sessiya bitib. Dəyişiklikləri kopyalayıb yenidən daxil olun.');
                    return;
                }
                if (response.status === 409) {
                    fileStatusText('Fayl diskdə dəyişib. Dəyişikliklərinizi kopyalayın və faylı yenidən açın.');
                    return;
                }
                if (!response.ok) throw new Error();
                file.version = (await response.json()).version;
                file.saved = value;
                fileStatusText('Saxlandı.');
            } catch {
                fileStatusText('Faylı saxlamaq mümkün olmadı.');
            } finally {
                file.saving = false;
                saveFile.disabled = fileEditor.value === file.saved;
            }
        });

        function parentOf(path) {
            return path.slice(0, Math.max(0, path.lastIndexOf('/')));
        }

        function treeIcon(name, style = name) {
            const namespace = 'http://www.w3.org/2000/svg';
            const icon = document.createElementNS(namespace, 'svg');
            const use = document.createElementNS(namespace, 'use');
            icon.setAttribute('class', 'icon icon-' + style);
            icon.setAttribute('aria-hidden', 'true');
            icon.setAttribute('focusable', 'false');
            use.setAttribute('href', '#icon-' + name);
            icon.append(use);
            return icon;
        }

        const fileTypeIcons = new Map([
            ['php', 'php'], ['phtml', 'php'], ['html', 'html'], ['htm', 'html'],
            ['css', 'css'], ['scss', 'css'], ['sass', 'css'], ['less', 'css'],
            ['js', 'js'], ['jsx', 'js'], ['mjs', 'js'], ['cjs', 'js'],
            ['ts', 'ts'], ['tsx', 'ts'], ['json', 'json'], ['jsonc', 'json'],
            ['md', 'markdown'], ['markdown', 'markdown'], ['sql', 'sql'],
            ['py', 'python'], ['pyw', 'python'], ['xml', 'xml'],
            ['sh', 'shell'], ['bash', 'shell'], ['ps1', 'shell'], ['bat', 'shell'], ['cmd', 'shell'],
            ['env', 'config'], ['gitignore', 'config'], ['ini', 'config'], ['toml', 'config'],
            ['yaml', 'config'], ['yml', 'config']
        ]);

        function fileIcon(name) {
            const extension = name.includes('.') ? name.split('.').pop().toLowerCase() : '';
            const type = fileTypeIcons.get(extension);
            if (type) return treeIcon(type);
            if (/^(png|jpe?g|gif|webp|avif|bmp|ico|svg)$/.test(extension)) return treeIcon('image', 'media');
            if (/^(mp4|webm|ogv|mov|mkv|avi)$/.test(extension)) return treeIcon('video', 'media');
            if (/^(mp3|wav|ogg|m4a|aac|flac)$/.test(extension)) return treeIcon('audio', 'media');
            if (/^(zip|rar|7z|tar|gz)$/.test(extension)) return treeIcon('archive');
            return treeIcon('file');
        }

        async function showFolder(path, historyPosition = null) {
            const currentRequest = ++request;
            const segments = path === '' ? [] : path.split('/');
            const branches = ['', ...segments.map((_, index) => segments.slice(0, index + 1).join('/'))];
            folderError.hidden = true;

            try {
                const levels = await Promise.all(branches.map(async branch => {
                    const response = await fetch(pageUrl + '?folder=' + encodeURIComponent(branch));
                    if (response.status === 401) {
                        window.location.replace(pageUrl);
                    }
                    if (response.status === 404 && (initialFolder === branch || initialFolder.startsWith(branch + '/'))) {
                        return null;
                    }
                    if (!response.ok) {
                        throw new Error('Folder request failed');
                    }
                    return response.json();
                }));
                if (currentRequest !== request) return;

                const content = document.createDocumentFragment();
                let list = content;
                levels.forEach((entries, depth) => {
                    let nextList;
                    const children = entries ?? [];
                    const nextSegment = segments[depth];
                    if (nextSegment !== undefined && !children.some(entry => entry.folder && entry.name === nextSegment)) {
                        children.unshift({ name: nextSegment, folder: true });
                    }
                    if (children.length === 0 || entries === null) {
                        const empty = document.createElement('li');
                        empty.textContent = entries === null ? 'Qovluğun siyahısı əlçatan deyil.' : 'Qovluq boşdur.';
                        list.append(empty);
                    }
                    for (const entry of children) {
                        const item = document.createElement('li');
                        const label = document.createElement('button');
                        const entryPath = branches[depth] ? branches[depth] + '/' + entry.name : entry.name;
                        const expanded = entry.folder && entryPath === branches[depth + 1];
                        const name = document.createElement('span');
                        name.className = 'tree-name';
                        name.textContent = entry.name;
                        label.type = 'button';
                        if (entry.folder) {
                            const arrow = treeIcon('chevron');
                            arrow.classList.toggle('is-expanded', expanded);
                            label.append(arrow, treeIcon(expanded ? 'folder-open' : 'folder', 'folder'), name);
                        } else {
                            const indent = document.createElement('span');
                            indent.className = 'file-indent';
                            indent.setAttribute('aria-hidden', 'true');
                            label.append(indent, fileIcon(entry.name), name);
                        }
                        label.addEventListener('contextmenu', event => {
                            event.stopPropagation();
                            showMenu(event, entryPath, entry.folder);
                        });
                        if (entry.folder) {
                            label.addEventListener('click', () => showFolder(expanded ? branches[depth] : entryPath));
                            label.setAttribute('aria-expanded', String(expanded));
                            if (entryPath === path) label.setAttribute('aria-current', 'location');
                        } else {
                            label.addEventListener('click', () => openFile(entryPath));
                        }
                        item.append(label);
                        if (expanded) {
                            nextList = document.createElement('ul');
                            item.append(nextList);
                        }
                        list.append(item);
                    }
                    list = nextList;
                });
                tree.replaceChildren(content);

                if (historyPosition !== null) {
                    position = historyPosition;
                } else if (visits[position] !== path) {
                    visits.splice(position + 1, visits.length, path);
                    position++;
                }
                pathLabel.textContent = rootPath + path;
                back.disabled = position === 0;
                forward.disabled = position === visits.length - 1;
                up.disabled = path === '';
                if (uploadStatus.hidden) uploadButton.disabled = false;
                downloadButton.disabled = false;
                if (!terminalBusy) setTerminalReady(true);
                if (!terminalDirectory) terminalDirectoryLabel.textContent = rootPath + path;
            } catch {
                if (currentRequest !== request) return;
                folderError.textContent = 'Qovluğu açmaq mümkün olmadı.';
                folderError.hidden = false;
            }
        }

        back.addEventListener('click', () => showFolder(visits[position - 1], position - 1));
        forward.addEventListener('click', () => showFolder(visits[position + 1], position + 1));
        up.addEventListener('click', () => showFolder(parentOf(visits[position])));
        showFolder(initialFolder);
    </script>
<?php else: ?>
    <?php $showRememberedPassword = $rememberSelected && $rememberedLogin !== null; ?>
    <main>
        <h1>Giriş</h1>
        <p id="login-error" role="alert"<?= $error === '' ? ' hidden' : '' ?>><?= htmlspecialchars($error, ENT_QUOTES, 'UTF-8') ?></p>
        <form id="login-form" method="post" action="<?= $pageUrl ?>" autocomplete="on">
            <input type="hidden" name="csrf" value="<?= $csrf ?>">
            <label>İstifadəçi adı
                <input name="username" autocomplete="username" value="<?= htmlspecialchars($rememberedLogin['username'] ?? '', ENT_QUOTES, 'UTF-8') ?>" required>
            </label>
            <label>Şifrə
                <input type="password" name="password" aria-describedby="remembered-password-hint"
                    autocomplete="<?= $showRememberedPassword ? 'off' : 'current-password' ?>"
                    value="<?= $showRememberedPassword ? htmlspecialchars($rememberedLogin['password'], ENT_QUOTES, 'UTF-8') : '' ?>" required>
                <span id="remembered-password-hint"<?= $showRememberedPassword ? '' : ' hidden' ?>>Şifrə yadda saxlanıb.</span>
            </label>
            <label class="remember-option">
                <input type="checkbox" name="remember" value="1"<?= $rememberSelected ? ' checked' : '' ?>>
                Məni xatırla
            </label>
            <input type="hidden" name="action" value="login">
            <button class="icon-button" type="submit"><?= ideIcon('login') ?>Daxil ol</button>
        </form>
    </main>
    <script>
        const loginForm = document.getElementById('login-form');
        const rememberedUsername = <?= json_encode($rememberedLogin['username'] ?? null, JSON_HEX_TAG | JSON_INVALID_UTF8_SUBSTITUTE) ?>;
        const rememberedPasswordHint = document.getElementById('remembered-password-hint');
        const passwordField = loginForm.elements.password;
        function updatePasswordField() {
            const useRemembered = rememberedUsername !== null && loginForm.elements.remember.checked
                && loginForm.elements.username.value === rememberedUsername && passwordField.defaultValue !== '';
            if (useRemembered && passwordField.value === '') {
                passwordField.value = passwordField.defaultValue;
            } else if (!useRemembered && passwordField.value === passwordField.defaultValue) {
                passwordField.value = '';
            }
            passwordField.autocomplete = useRemembered ? 'off' : 'current-password';
            rememberedPasswordHint.hidden = !useRemembered;
        }
        loginForm.elements.remember.addEventListener('change', updatePasswordField);
        loginForm.elements.username.addEventListener('input', updatePasswordField);
        updatePasswordField();
        loginForm.addEventListener('submit', () => {
            const remember = loginForm.elements.remember.checked;
            loginForm.autocomplete = remember ? 'on' : 'off';
            loginForm.elements.username.autocomplete = remember ? 'username' : 'off';
            loginForm.elements.password.autocomplete = remember && rememberedPasswordHint.hidden ? 'current-password' : 'off';
        });
    </script>
<?php endif; ?>
</body>
</html>
