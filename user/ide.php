<?php
const FILENAME = 'ide.php';
const IDE_BOOTSTRAP_USERNAME = '';
const IDE_BOOTSTRAP_PASSWORD_HASH = '';
const PASSWORD_RESET_EMAIL = '';
const PASSWORD_RESET_FROM = '';
const IDE_ENABLE_REMOTE_LOGIN = false;
const IDE_WORKSPACE_PATH = '';
const IDE_ALLOW_PUBLIC_READ = false;
const IDE_ALLOW_PUBLIC_STATIC_EDIT = false;
const ZIP_MAX_ENTRIES = 5000;
const ZIP_MAX_BYTES = 512 * 1024 * 1024;
const IDE_UPLOAD_MAX_BYTES = 64 * 1024 * 1024;

function ideIsLoopbackRequest(): bool
{
    return in_array($_SERVER['REMOTE_ADDR'] ?? '', ['127.0.0.1', '::1'], true)
        && preg_match('/^(?:localhost|127\.0\.0\.1|\[::1\])(?::[0-9]+)?$/iD', $_SERVER['HTTP_HOST'] ?? '') === 1
        && !isset($_SERVER['HTTP_FORWARDED']) && !isset($_SERVER['HTTP_X_FORWARDED_FOR'])
        && !isset($_SERVER['HTTP_X_REAL_IP']) && !isset($_SERVER['HTTP_X_FORWARDED_HOST'])
        && !isset($_SERVER['HTTP_X_FORWARDED_PROTO']) && !isset($_SERVER['HTTP_X_FORWARDED_PORT']);
}

function ideValidUsername($value): bool
{
    return is_string($value) && trim($value) !== '' && strlen($value) <= 128
        && !preg_match('/[\x00-\x1f\x7f]/', $value) && preg_match('//u', $value) === 1;
}

function ideValidNewPassword($value): bool
{
    return is_string($value) && strlen($value) <= 72
        && !preg_match('/[\x00-\x1f\x7f]/', $value) && preg_match_all('/./us', $value) >= 15;
}

function ideCookiePath(): string
{
    $script = $_SERVER['SCRIPT_NAME'] ?? '';
    return preg_match('/^\/[^;\x00-\x20\x7f]+$/D', $script) ? $script : '/' . rawurlencode(FILENAME);
}

function rememberCookieOptions(int $expires): array
{
    return [
        'expires' => $expires,
        'path' => ideCookiePath(),
        'secure' => in_array(strtolower($_SERVER['HTTPS'] ?? ''), ['on', '1'], true),
        'httponly' => true,
        'samesite' => 'Strict',
    ];
}

function ideAudit(string $event): void
{
    $address = $_SERVER['REMOTE_ADDR'] ?? '';
    $source = filter_var($address, FILTER_VALIDATE_IP) ? $address : 'unknown';
    error_log('[IDE Z32] ' . $event . ' source=' . $source);
}

function reserveIdeAttempt(string $operation, array $limits): int
{
    $directory = realpath(sys_get_temp_dir());
    $documentRoot = realpath($_SERVER['DOCUMENT_ROOT'] ?? __DIR__);
    if ($directory === false || $documentRoot === false || idePathInside($directory, $documentRoot)) return -1;
    $path = $directory . DIRECTORY_SEPARATOR . '.idez32-rate-' . hash('sha256', __FILE__ . ':' . $operation);
    if (is_link($path)) return -1;
    $previousMask = umask(0077);
    try {
        $handle = @fopen($path, 'c+b');
    } finally {
        umask($previousMask);
    }
    if ($handle === false) return -1;
    try {
        $info = fstat($handle);
        if ($info === false || ($info['mode'] & 0170000) !== 0100000 || $info['nlink'] !== 1
            || (DIRECTORY_SEPARATOR !== '\\' && ($info['mode'] & 0077) !== 0)
            || !flock($handle, LOCK_EX)) return -1;
        $saved = stream_get_contents($handle, 262145);
        if ($saved === false || strlen($saved) > 262144) return -1;
        $history = $saved === '' ? [] : json_decode($saved, true);
        if (!is_array($history)) return -1;
        $now = time();
        $history = array_filter($history, static fn($bucket) => is_array($bucket)
            && is_int($bucket['count'] ?? null) && ($bucket['expires'] ?? 0) > $now);
        foreach ($limits as $key => [$limit, $seconds]) {
            $bucket = $history[$key] ?? ['count' => 0, 'expires' => $now + $seconds];
            if ($bucket['count'] >= $limit) return max(1, $bucket['expires'] - $now);
            $bucket['count']++;
            $history[$key] = $bucket;
        }
        $encoded = json_encode($history);
        if ($encoded === false || !rewind($handle) || fwrite($handle, $encoded) !== strlen($encoded)
            || !ftruncate($handle, strlen($encoded)) || !fflush($handle)) return -1;
        return 0;
    } finally {
        fclose($handle);
    }
}

function sendPasswordResetEmail(string $subject, string $body): bool
{
    $address = getenv('IDE_RESET_EMAIL') ?: PASSWORD_RESET_EMAIL;
    if (!filter_var($address, FILTER_VALIDATE_EMAIL)) {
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
    $sender = getenv('IDE_RESET_FROM') ?: (PASSWORD_RESET_FROM !== '' ? PASSWORD_RESET_FROM : (string) ini_get('sendmail_from'));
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
        $accepted = mail($address, $subject, "IDE: $host\r\n\r\n" . $body, $headers);
        if (!$accepted) {
            error_log('IDE password reset: the configured mail transport did not accept the message.');
        }
        return $accepted;
    } finally {
        restore_error_handler();
    }
}

function ideConfiguredAccount(bool $localRequest): ?array
{
    $envUsername = getenv('IDE_BOOTSTRAP_USERNAME');
    $envHash = getenv('IDE_BOOTSTRAP_PASSWORD_HASH');
    $managed = ($envUsername !== false && $envUsername !== '') || ($envHash !== false && $envHash !== '');
    if (!$localRequest && !IDE_ENABLE_REMOTE_LOGIN) return null;

    $username = $managed ? $envUsername : IDE_BOOTSTRAP_USERNAME;
    $hash = $managed ? $envHash : IDE_BOOTSTRAP_PASSWORD_HASH;
    if (!ideValidUsername($username) || !is_string($hash)
        || (password_get_info($hash)['algo'] ?? null) === null) return null;

    $username = trim($username);
    return [
        'username' => $username,
        'hash' => $hash,
        'version' => hash('sha256', $username . "\0" . $hash),
        'managed' => $managed,
    ];
}

function ideSetSessionCookie(int $expires): void
{
    setcookie(session_name(), session_id(), rememberCookieOptions($expires));
}

function ideActivateSession(array $account, int $rememberUntil = 0): void
{
    if (!session_regenerate_id(true)) {
        http_response_code(503);
        exit('Təhlükəsiz giriş sessiyası yaradıla bilmədi.');
    }
    $_SESSION = [
        'authenticated' => true,
        'auth_version' => $account['version'],
        'authenticated_at' => time(),
        'last_activity' => time(),
        'csrf' => bin2hex(random_bytes(32)),
        'remember_until' => $rememberUntil,
    ];
    ideSetSessionCookie($rememberUntil);
}

function ideReplaceCredential(string $username, string $hash): bool
{
    $file = __FILE__;
    $lock = @fopen($file, 'r+b');
    if ($lock === false) return false;
    $temporary = null;

    try {
        if (!flock($lock, LOCK_EX)) return false;
        $original = stream_get_contents($lock);
        if ($original === false) return false;
        $newSource = $original;
        foreach ([
            'IDE_BOOTSTRAP_USERNAME' => [IDE_BOOTSTRAP_USERNAME, $username],
            'IDE_BOOTSTRAP_PASSWORD_HASH' => [IDE_BOOTSTRAP_PASSWORD_HASH, $hash],
        ] as $name => [$previous, $next]) {
            $line = "const $name = " . var_export($previous, true) . ';';
            $pattern = '/^' . preg_quote($line, '/') . '(?=\r?$)/m';
            if (preg_match_all($pattern, $newSource) !== 1) return false;
            $newSource = preg_replace_callback($pattern,
                static fn () => "const $name = " . var_export($next, true) . ';', $newSource, 1);
            if ($newSource === null) return false;
        }

        $metadata = fstat($lock);
        if ($metadata === false) return false;
        $temporary = __DIR__ . DIRECTORY_SEPARATOR . '.idez32-auth-' . bin2hex(random_bytes(16)) . '.php';
        $staged = @fopen($temporary, 'xb');
        if ($staged === false) {
            $temporary = null;
            return false;
        }
        try {
            $info = fstat($staged);
            if (DIRECTORY_SEPARATOR !== '\\'
                && ($info === false || $metadata['uid'] !== $info['uid'] || $metadata['gid'] !== $info['gid']
                    || !@chmod($temporary, $metadata['mode'] & 0777))) return false;
            if (fwrite($staged, $newSource) !== strlen($newSource) || !fflush($staged)
                || (function_exists('fsync') && !fsync($staged))) return false;
        } finally {
            fclose($staged);
        }

        if (DIRECTORY_SEPARATOR === '\\') {
            fclose($lock);
            $lock = null;
        }
        clearstatcache(true, $file);
        if (@file_get_contents($file) !== $original) return false;
        if (!@rename($temporary, $file)) {
            if (DIRECTORY_SEPARATOR !== '\\') return false;
            $lock = @fopen($file, 'r+b');
            if ($lock === false || !flock($lock, LOCK_EX) || stream_get_contents($lock) !== $original) return false;
            rewind($lock);
            if (fwrite($lock, $newSource) !== strlen($newSource) || !ftruncate($lock, strlen($newSource))
                || !fflush($lock)) {
                rewind($lock);
                fwrite($lock, $original);
                ftruncate($lock, strlen($original));
                fflush($lock);
                return false;
            }
        }
        if (function_exists('opcache_invalidate')) {
            opcache_invalidate($file, true);
        }
        return true;
    } finally {
        if (is_resource($lock)) fclose($lock);
        if (is_string($temporary) && is_file($temporary)) @unlink($temporary);
    }
}

$usingHttps = in_array(strtolower($_SERVER['HTTPS'] ?? ''), ['on', '1'], true);
$localRequest = ideIsLoopbackRequest();
if (!$usingHttps && !$localRequest) {
    http_response_code(403);
    header('Content-Type: text/plain; charset=utf-8');
    exit('IDE Z32 uzaq bağlantılarda HTTPS tələb edir.');
}

session_name('IDEZ32SESSID');
if (!@session_start([
    'use_strict_mode' => 1,
    'use_only_cookies' => 1,
    'cookie_httponly' => true,
    'cookie_samesite' => 'Lax',
    'cookie_secure' => $usingHttps,
    'cookie_path' => ideCookiePath(),
])) {
    http_response_code(503);
    header('Content-Type: text/plain; charset=utf-8');
    exit('PHP sessiyası açıla bilmədi. Serverin sessiya saxlama ayarını yoxlayın.');
}

header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: DENY');
header("Content-Security-Policy: frame-ancestors 'none'; object-src 'none'; base-uri 'none'; form-action 'self'");
header('Permissions-Policy: camera=(), microphone=(), geolocation=()');
header('Referrer-Policy: same-origin');
if ($usingHttps && !$localRequest) header('Strict-Transport-Security: max-age=31536000');
$pageUrl = rawurlencode(FILENAME);
$error = '';
$_SESSION['csrf'] ??= bin2hex(random_bytes(32));
$account = ideConfiguredAccount($localRequest);
$canReset = $localRequest && $account !== null && !$account['managed'] && is_writable(__FILE__) && is_writable(__DIR__)
    && filter_var(getenv('IDE_RESET_EMAIL') ?: PASSWORD_RESET_EMAIL, FILTER_VALIDATE_EMAIL) !== false;
$sessionExpired = false;
$now = time();
$sessionVersion = $_SESSION['auth_version'] ?? null;
$sameAccount = $account !== null && empty($_SESSION['loopback_only'])
    && is_string($sessionVersion) && hash_equals($account['version'], $sessionVersion);
$rememberUntil = $sameAccount && is_int($_SESSION['remember_until'] ?? null) && $_SESSION['remember_until'] > $now
    ? $_SESSION['remember_until'] : 0;

if (!empty($_SESSION['authenticated'])) {
    if (!$sameAccount || ($now - ($_SESSION['last_activity'] ?? 0)) >= 1800
        || ($now - ($_SESSION['authenticated_at'] ?? 0)) >= 28800) {
        $sessionExpired = true;
        $_SESSION = ['csrf' => bin2hex(random_bytes(32))];
        if ($rememberUntil > 0) {
            $_SESSION['auth_version'] = $sessionVersion;
            $_SESSION['remember_until'] = $rememberUntil;
        }
        session_regenerate_id(true);
        ideSetSessionCookie($rememberUntil);
    } else {
        $_SESSION['last_activity'] = $now;
    }
}
foreach (['ide_remember', 'ide_remember_token'] as $obsoleteCookie) {
    if (isset($_COOKIE[$obsoleteCookie])) setcookie($obsoleteCookie, '', rememberCookieOptions(time() - 3600));
}
$resetPage = ($_GET['rst'] ?? '') === 'resetpassword';
if ($resetPage) {
    header('X-Robots-Tag: noindex, nofollow');
    header('Referrer-Policy: no-referrer');
}
$resetMessage = '';
$canResume = empty($_SESSION['authenticated']) && $rememberUntil > 0;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $csrf = $_POST['csrf'] ?? '';
    if (!is_string($csrf) || !hash_equals($_SESSION['csrf'], $csrf)) {
        http_response_code($sessionExpired ? 401 : 400);
        exit('Sorğu etibarsızdır. Səhifəni yeniləyin və yenidən cəhd edin.');
    }

    $action = $_POST['action'] ?? '';
    if ($resetPage && $canReset && $action === 'send-reset-code') {
        $reset = $_SESSION['password_reset'] ?? [];
        if (($reset['sent'] ?? 0) > time() - 60) {
            $resetMessage = 'Yeni kod istəmək üçün bir dəqiqə gözləyin.';
        } else {
            $delay = reserveIdeAttempt('reset', ['account' => [1, 60]]);
            if ($delay !== 0) {
                http_response_code($delay > 0 ? 429 : 503);
                if ($delay > 0) header('Retry-After: ' . $delay);
                $error = $delay > 0 ? 'Yeni kod üçün bir dəqiqə gözləyin.' : 'Bərpa xidməti müvəqqəti əlçatan deyil.';
            } else {
                $code = (string) random_int(10000000, 99999999);
                if (sendPasswordResetEmail('IDE password reset code', "Bərpa kodu: $code\r\nKod 15 dəqiqə etibarlıdır.\r\n")) {
                    unset($_SESSION['password_reset_verified']);
                    $_SESSION['password_reset'] = [
                        'hash' => hash_hmac('sha256', $code, $account['version']),
                        'version' => $account['version'],
                        'sent' => time(),
                        'attempts' => 0,
                    ];
                    $resetMessage = 'Bərpa kodu poçt serverinə ötürüldü.';
                    ideAudit('reset_code_sent');
                } else {
                    $error = 'Bərpa kodunu göndərmək mümkün olmadı. E-poçt ünvanını və serverin poçt ayarlarını yoxlayın.';
                }
            }
        }
    }
    if ($resetPage && $canReset && $action === 'confirm-reset') {
        $reset = $_SESSION['password_reset'] ?? [];
        $code = $_POST['reset_code'] ?? '';
        if (($reset['sent'] ?? 0) <= time() - 900 || ($reset['version'] ?? '') !== $account['version']
            || ($reset['attempts'] ?? 0) >= 5) {
            unset($_SESSION['password_reset']);
            $error = 'Bərpa kodunun müddəti bitib və ya cəhd həddi dolub. Yeni kod istəyin.';
        } elseif (!is_string($code) || !preg_match('/^[0-9]{8}$/D', $code)
            || !hash_equals($reset['hash'], hash_hmac('sha256', $code, $account['version']))) {
            $_SESSION['password_reset']['attempts']++;
            $error = 'Bərpa kodu yanlışdır.';
        } else {
            unset($_SESSION['password_reset']);
            $_SESSION['password_reset_verified'] = [
                'version' => $account['version'],
                'expires' => time() + 900,
            ];
            $resetMessage = 'Kod təsdiqləndi. Yeni şifrənizi yazın.';
        }
    }
    if ($resetPage && $canReset && $action === 'save-reset-password') {
        $verified = $_SESSION['password_reset_verified'] ?? [];
        $newUsername = $_POST['new_username'] ?? null;
        $newPassword = $_POST['new_password'] ?? null;
        $confirmation = $_POST['confirm_password'] ?? null;
        if (($verified['expires'] ?? 0) <= time() || ($verified['version'] ?? '') !== $account['version']) {
            unset($_SESSION['password_reset_verified']);
            $error = 'Bərpa icazəsinin müddəti bitib. Yeni kod istəyin.';
        } elseif (!ideValidUsername($newUsername)) {
            $error = 'Boş olmayan və ən çox 128 baytlıq istifadəçi adı yazın.';
        } elseif (!ideValidNewPassword($newPassword)) {
            $error = 'Ən azı 15 simvolluq və ən çox 72 baytlıq şifrə yazın.';
        } elseif (!is_string($confirmation) || !hash_equals($newPassword, $confirmation)) {
            $error = 'Yazdığınız şifrələr eyni deyil.';
        } elseif (password_verify($newPassword, $account['hash'])) {
            $error = 'Cari şifrədən fərqli şifrə yazın.';
        } else {
            if (ideReplaceCredential(trim($newUsername), password_hash($newPassword, PASSWORD_DEFAULT))) {
                $_SESSION = ['csrf' => bin2hex(random_bytes(32))];
                session_regenerate_id(true);
                ideSetSessionCookie(0);
                $resetMessage = 'Giriş məlumatları dəyişdirildi. Yeni məlumatlarla daxil ola bilərsiniz.';
                ideAudit('credentials_changed');
                sendPasswordResetEmail('IDE account updated', "Giriş məlumatları dəyişdirildi.\r\n");
            } else {
                $error = 'Şifrə yenilənmədi. ide.php faylının yazma icazəsini və giriş sabitlərini yoxlayın.';
            }
        }
    }
    if ($action === 'logout') {
        if (!empty($_SESSION['authenticated'])) ideAudit('logout');
        $_SESSION = [];
        session_destroy();
        setcookie(session_name(), '', rememberCookieOptions(time() - 3600));
        header('Location: ' . $pageUrl, true, 303);
        exit;
    }

    if ($action === 'remember-login') {
        if ($canResume && $account !== null) {
            ideActivateSession($account, $rememberUntil);
            ideAudit('remembered_login_ok');
            header('Location: ' . $pageUrl, true, 303);
            exit;
        }
        $error = 'Yadda saxlanmış giriş bitib. Şifrə ilə daxil olun.';
    }

    if ($action === 'login' && $account !== null) {
        $source = hash('sha256', $_SERVER['REMOTE_ADDR'] ?? '');
        $delay = reserveIdeAttempt('login', [$source => [8, 300], 'account' => [80, 300]]);
        $username = $_POST['username'] ?? '';
        $password = $_POST['password'] ?? '';
        if ($delay !== 0) {
            http_response_code($delay > 0 ? 429 : 503);
            if ($delay > 0) header('Retry-After: ' . $delay);
            $error = $delay > 0 ? 'Giriş cəhdlərinin həddi dolub. Bir qədər sonra yenidən yoxlayın.'
                : 'Giriş xidməti müvəqqəti əlçatan deyil.';
        } elseif (is_string($username) && is_string($password) && strlen($password) <= 72
            && ideValidNewPassword($password)
            && hash_equals($account['username'], $username) && password_verify($password, $account['hash'])) {
            $remember = ($_POST['remember'] ?? '') === '1' ? time() + 30 * 86400 : 0;
            ideActivateSession($account, $remember);
            ideAudit('login_ok');
            header('Location: ' . $pageUrl, true, 303);
            exit;
        } else {
            ideAudit('login_failed');
            $error = 'İstifadəçi adı və ya şifrə yanlışdır.';
        }
    }
}

$loggedIn = $_SESSION['authenticated'] ?? false;
$csrf = htmlspecialchars($_SESSION['csrf'], ENT_QUOTES, 'UTF-8');

function idePathInside(string $path, string $directory): bool
{
    $directoryPrefix = rtrim($directory, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR;
    if (DIRECTORY_SEPARATOR === '\\') {
        return strcasecmp($path, $directory) === 0 || strncasecmp($path, $directoryPrefix, strlen($directoryPrefix)) === 0;
    }
    return $path === $directory || str_starts_with($path, $directoryPrefix);
}

function ideWorkspaceDirectory(): ?string
{
    $configured = getenv('IDE_WORKSPACE') ?: IDE_WORKSPACE_PATH;
    $useDefault = $configured === false || $configured === '';
    if (!$useDefault && !(DIRECTORY_SEPARATOR === '\\'
        ? preg_match('~^(?:[A-Za-z]:[\\\\/]|[\\\\/]{2})~', $configured)
        : str_starts_with($configured, '/'))) {
        return null;
    }
    $candidate = $useDefault ? __DIR__ : $configured;
    if (is_link($candidate)) {
        return null;
    }
    $resolved = realpath($candidate);
    if ($resolved === false || !is_dir($resolved) || !is_readable($resolved) || dirname($resolved) === $resolved) {
        return null;
    }
    if (idePathInside(__DIR__, $resolved) && !idePathInside($resolved, __DIR__)) {
        return null;
    }
    return $resolved;
}

function ideIsApplicationFile(string $path): bool
{
    return DIRECTORY_SEPARATOR === '\\' ? strcasecmp($path, __FILE__) === 0 : $path === __FILE__;
}

function idePublicWriteRestricted(string $path): bool
{
    $documentRoot = $_SERVER['DOCUMENT_ROOT'] ?? '';
    $public = $documentRoot !== '' ? realpath($documentRoot) : false;
    return $public === false || idePathInside($path, $public) || idePathInside($public, $path)
        || idePathInside($path, __DIR__) || idePathInside(__DIR__, $path);
}

function ideWorkspaceCanWrite(string $path): bool
{
    return !ideIsApplicationFile($path) && validFileName(basename($path)) && !idePublicWriteRestricted($path);
}

function ideCanSaveExistingFile(string $path, bool $workspaceWritable): bool
{
    if (!is_writable($path) || !is_writable(dirname($path))) return false;
    if ($workspaceWritable) return ideWorkspaceCanWrite($path);
    $documentRoot = realpath($_SERVER['DOCUMENT_ROOT'] ?? '');
    return IDE_ALLOW_PUBLIC_READ && IDE_ALLOW_PUBLIC_STATIC_EDIT && $documentRoot !== false
        && idePathInside($path, $documentRoot) && !ideIsApplicationFile($path)
        && preg_match('/^[\pL\pN_-]+(?:\.(?:min|bundle|module|[0-9]+|[0-9a-f]{8,32}))*\.(?:html?|css|m?js|txt|md|csv|json)$/iuD', basename($path)) === 1;
}

function ideCanMutateTree(string $source): bool
{
    if (!ideWorkspaceCanWrite($source)) return false;
    if (!is_dir($source)) return true;
    try {
        $pending = [$source];
        $count = 0;
        while ($pending) {
            foreach (new FilesystemIterator(array_pop($pending)) as $entry) {
                $item = $entry->getPathname();
                $real = $entry->getRealPath();
                if (++$count > ZIP_MAX_ENTRIES || $real === false || $entry->isLink()
                    || !idePathInside($real, $item) || !idePathInside($item, $real)
                    || !ideWorkspaceCanWrite($item)) return false;
                if ($entry->isDir()) {
                    $pending[] = $item;
                } else {
                    $info = @lstat($item);
                    if (!$entry->isFile() || $info === false || $info['nlink'] !== 1) return false;
                }
            }
        }
        return true;
    } catch (Throwable $e) {
        return false;
    }
}

function ideRejectWorkspaceWrite(): void
{
    http_response_code(403);
    echo json_encode(['error' => 'Qovluq yalnız oxunur, qorunan element var və ya əməliyyat fayl sayı həddini aşır.']);
    exit;
}

$root = $loggedIn ? ideWorkspaceDirectory() : null;
if ($root !== null && !$localRequest && idePublicWriteRestricted($root)) {
    $documentRoot = realpath($_SERVER['DOCUMENT_ROOT'] ?? __DIR__);
    if (!IDE_ALLOW_PUBLIC_READ || $documentRoot === false || !idePathInside($root, $documentRoot)) {
        $root = null;
    }
}
$prefix = $root === null ? '' : rtrim($root, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR;
$workspaceWritable = $root !== null && !idePublicWriteRestricted($root) && is_writable($root);
foreach (['preview-asset', 'terminal', 'upload', 'download', 'manage', 'file', 'folder'] as $endpoint) {
    if (isset($_GET[$endpoint]) && $root === null) {
        http_response_code($loggedIn ? 503 : 401);
        exit;
    }
}

function validFileName($name): bool
{
    if (!is_string($name) || $name === '' || $name === '.' || $name === '..'
        || preg_match('/^(?:\.idez32-|\.env(?:\.|$)|\.ht|\.git$|\.svn$|\.hg$|\.ssh$|\.aws$|\.gnupg$|\.codex$|\.agents$|\.npmrc$|\.netrc$|\.user\.ini$|auth\.json$|wp-config\.php$|web\.config$|id_(?:rsa|ed25519|ecdsa)(?:\.|$))|(?:\.(?:key|pem|pfx|p12))$/iD', $name)
        || strpbrk($name, "/\\:") !== false || preg_match('/[\x00-\x1f\x7f]/', $name)) {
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
    $current = $root;
    foreach (explode('/', $relative) as $part) {
        if (!validFileName($part)) {
            return false;
        }
        $candidate = rtrim($current, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR . $part;
        $resolved = realpath($candidate);
        if ($resolved === false || is_link($candidate) || ideIsApplicationFile($resolved) || !idePathInside($resolved, $root)
            || !idePathInside($candidate, $resolved) || !idePathInside($resolved, $candidate)) {
            return false;
        }
        $current = $resolved;
    }
    $info = @lstat($current);
    if ($info === false || (!is_dir($current) && (!is_file($current) || $info['nlink'] > 1))) {
        return false;
    }
    return $current;
}

if (isset($_GET['preview-asset'])) {
    if (!$loggedIn) {
        http_response_code(401);
        exit;
    }
    if ($_SERVER['REQUEST_METHOD'] !== 'GET') {
        http_response_code(405);
        exit;
    }
    session_write_close();
    $assetPath = transferPath($_GET['preview-asset'], $root, $prefix);
    $assetTypes = [
        'css' => 'text/css', 'js' => 'text/javascript', 'mjs' => 'text/javascript', 'cjs' => 'text/javascript',
        'woff' => 'font/woff', 'woff2' => 'font/woff2',
        'ttf' => 'font/ttf', 'otf' => 'font/otf', 'eot' => 'application/vnd.ms-fontobject',
        'png' => 'image/png', 'jpg' => 'image/jpeg', 'jpeg' => 'image/jpeg',
        'gif' => 'image/gif', 'webp' => 'image/webp', 'avif' => 'image/avif',
        'svg' => 'image/svg+xml', 'bmp' => 'image/bmp', 'ico' => 'image/x-icon',
    ];
    if ($assetPath === false || !is_file($assetPath) || !is_readable($assetPath)) {
        http_response_code(404);
        exit;
    }
    $assetMime = $assetTypes[strtolower(pathinfo($assetPath, PATHINFO_EXTENSION))] ?? null;
    $assetSize = filesize($assetPath);
    if ($assetMime === null || $assetSize === false || $assetSize > 8 * 1024 * 1024) {
        http_response_code(415);
        exit;
    }
    header('Content-Type: ' . $assetMime);
    header('Content-Disposition: attachment');
    header('X-Content-Type-Options: nosniff');
    header("Content-Security-Policy: sandbox; default-src 'none'");
    readfile($assetPath);
    exit;
}

function lockFileOperations()
{
    $lock = @fopen(__FILE__, 'rb');
    if ($lock !== false && !flock($lock, LOCK_EX)) {
        fclose($lock);
        return false;
    }
    return $lock;
}

function replaceWorkspaceFile(string $path, string $contents, string $version): int
{
    if (!is_writable($path)) return 403;
    $metadata = @stat($path);
    if ($metadata === false) return 404;

    $temporary = dirname($path) . DIRECTORY_SEPARATOR . '.idez32-save-' . bin2hex(random_bytes(16));
    $stream = @fopen($temporary, 'xb');
    if ($stream === false) return 403;
    try {
        if (DIRECTORY_SEPARATOR !== '\\') {
            $staged = fstat($stream);
            if ($staged === false || $metadata['uid'] !== $staged['uid'] || $metadata['gid'] !== $staged['gid']
                || !@chmod($temporary, $metadata['mode'] & 0777)) {
                return 403;
            }
        }
        if (fwrite($stream, $contents) !== strlen($contents) || !fflush($stream)
            || (function_exists('fsync') && !fsync($stream))) {
            return 500;
        }
        fclose($stream);
        $stream = null;

        clearstatcache(true, $path);
        $latest = @hash_file('sha256', $path);
        if ($latest === false || !hash_equals($version, $latest)) return 409;
        return @rename($temporary, $path) ? 200 : 403;
    } finally {
        if (is_resource($stream)) fclose($stream);
        if (file_exists($temporary)) @unlink($temporary);
    }
}

function terminalReply(string $directory, int $code, string $output = '', bool $truncated = false): void
{
    header('Content-Type: application/x-ndjson; charset=utf-8');
    header('X-Accel-Buffering: no');

    $length = strlen($output);
    for ($offset = 0; $offset < $length; $offset += 8192) {
        echo json_encode([
            'channel' => $code === 0 ? 'stdout' : 'stderr',
            'data' => base64_encode(substr($output, $offset, 8192)),
        ]) . "\n";
    }
    echo json_encode(['cwd' => $directory, 'code' => $code, 'truncated' => $truncated], JSON_INVALID_UTF8_SUBSTITUTE) . "\n";
    ideAudit($code === 0 ? 'terminal_ok' : 'terminal_rejected');
    exit;
}

function terminalResolveRelativePath(string $directory, string $argument): ?string
{
    $quote = $argument[0] ?? '';
    if ($quote === '"' || $quote === "'") {
        if (strlen($argument) < 2 || substr($argument, -1) !== $quote) return null;
        $argument = substr($argument, 1, -1);
    }
    $argument = str_replace('\\', '/', $argument);
    $absolute = str_starts_with($argument, '/') || $argument === '~' || str_starts_with($argument, '~/');
    if ($absolute && str_starts_with($argument, '~')) $argument = substr($argument, 1);
    $parts = $absolute || $directory === '' ? [] : explode('/', $directory);
    foreach (explode('/', $argument) as $part) {
        if ($part === '' || $part === '.') continue;
        if ($part === '..') {
            if ($parts === []) return null;
            array_pop($parts);
        } elseif (validFileName($part)) {
            $parts[] = $part;
        } else {
            return null;
        }
    }
    return implode('/', $parts);
}

function terminalListDirectory(string $path): ?array
{
    $handle = @opendir($path);
    if ($handle === false) return null;
    $entries = [];
    $bytes = 0;
    $scanned = 0;
    $truncated = false;
    while (($name = readdir($handle)) !== false) {
        if ($name === '.' || $name === '..') continue;
        $displayName = addcslashes($name, "\0..\37\177");
        $label = $displayName . (is_dir($path . DIRECTORY_SEPARATOR . $name) ? '/' : '') . "\n";
        if (++$scanned > 2048 || $bytes + strlen($label) > 128 * 1024) {
            $truncated = true;
            break;
        }
        $bytes += strlen($label);
        $entries[] = $label;
    }
    closedir($handle);
    natcasesort($entries);
    return [implode('', $entries), $truncated];
}

if (isset($_GET['terminal'])) {
    if (!$loggedIn) {
        http_response_code(401);
        exit;
    }
    if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
        http_response_code(405);
        exit;
    }
    session_write_close();
    $command = $_POST['command'] ?? null;
    if (!is_string($command) || trim($command) === '' || strlen($command) > 4096
        || preg_match('/[\x00-\x08\x0a-\x1f\x7f]/', $command)) {
        http_response_code(400);
        exit;
    }
    $terminalLock = lockFileOperations();
    if ($terminalLock === false) {
        http_response_code(503);
        exit;
    }
    $cwd = $_POST['cwd'] ?? ($_POST['folder'] ?? '');
    $directory = transferPath($cwd, $root, $prefix);
    if ($directory === false || !is_dir($directory)) {
        terminalReply('', 1, "Əvvəlki qovluq əlçatan deyil. Terminal iş qovluğunun kökünə qayıtdı.\n");
    }

    [$verb, $argument] = array_pad(preg_split('/[ \t]+/', trim($command), 2), 2, '');
    $verb = strtolower($verb);
    if (!in_array($verb, ['help', 'pwd', 'cd', 'ls', 'dir', 'cat', 'type', 'clear', 'cls'], true)) {
        terminalReply($cwd, 127, "Əmr mövcud deyil. Əmrlərin siyahısı üçün help yazın.\n");
    }
    if (in_array($verb, ['help', 'pwd', 'clear', 'cls'], true)) {
        if ($argument !== '') terminalReply($cwd, 2, "$verb əmri parametr qəbul etmir.\n");
        $output = match ($verb) {
            'help' => "pwd                 cari qovluğu göstər\ncd [qovluq]         qovluğu dəyiş\nls / dir [qovluq]   faylları göstər\ncat / type <fayl>   mətn faylını oxu\nclear / cls         terminalı təmizlə\n",
            'pwd' => '/' . $cwd . "\n",
            default => '',
        };
        terminalReply($cwd, 0, $output);
    }
    if (($verb === 'cat' || $verb === 'type') && $argument === '') {
        terminalReply($cwd, 2, "Mətn faylının yolunu yazın.\n");
    }

    $relative = terminalResolveRelativePath($cwd, $verb === 'cd' && $argument === '' ? '/' : $argument);
    $target = $relative === null ? false : transferPath($relative, $root, $prefix);
    if ($target === false) terminalReply($cwd, 1, "Yol iş qovluğunda tapılmadı.\n");

    if ($verb === 'cd') {
        if (!is_dir($target)) terminalReply($cwd, 1, "Göstərilən yol qovluq deyil.\n");
        terminalReply($relative, 0, '/' . $relative . "\n");
    }
    if ($verb === 'ls' || $verb === 'dir') {
        if (is_file($target)) terminalReply($cwd, 0, basename($relative) . "\n");
        $listing = is_dir($target) ? terminalListDirectory($target) : null;
        if ($listing === null) terminalReply($cwd, 1, "Qovluğu oxumaq mümkün deyil.\n");
        terminalReply($cwd, 0, $listing[0], $listing[1]);
    }

    $limit = 128 * 1024;
    $contents = is_file($target) && is_readable($target)
        ? @file_get_contents($target, false, null, 0, $limit + 1) : false;
    if ($contents === false || preg_match('/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/', $contents)) {
        terminalReply($cwd, 1, "Oxuna bilən mətn faylı göstərilməlidir.\n");
    }
    terminalReply($cwd, 0, substr($contents, 0, $limit), strlen($contents) > $limit);
}

function countZipEntry(array &$quota, int $bytes, int $depth): void
{
    if ($depth > 32 || ++$quota['entries'] > ZIP_MAX_ENTRIES || $bytes < 0
        || $bytes > ZIP_MAX_BYTES - $quota['bytes']) {
        throw new LengthException('ZIP quota exceeded.');
    }
    $quota['bytes'] += $bytes;
}

function addDirectoryToZip(PharData $archive, string $directory, string $entry, array &$quota, int $depth = 0): void
{
    countZipEntry($quota, 0, $depth);
    $archive->addEmptyDir($entry);
    foreach (new FilesystemIterator($directory) as $item) {
        if (!validFileName($item->getFilename())) continue;
        $path = $item->getPathname();
        $resolved = $item->getRealPath();
        $samePath = $resolved !== false && (DIRECTORY_SEPARATOR === '\\'
            ? strcasecmp($resolved, $path) === 0 : $resolved === $path);
        if ($item->isLink() || !$samePath || ideIsApplicationFile($resolved)) {
            continue;
        }

        $child = $entry . '/' . $item->getFilename();
        if ($item->isDir()) {
            addDirectoryToZip($archive, $resolved, $child, $quota, $depth + 1);
        } elseif ($item->isFile()) {
            $info = @lstat($resolved);
            if ($info === false || $info['nlink'] > 1) continue;
            countZipEntry($quota, $item->getSize(), $depth + 1);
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
    if (!$workspaceWritable) ideRejectWorkspaceWrite();
    $directory = transferPath($_POST['folder'] ?? null, $root, $prefix);
    $file = $_FILES['upload'] ?? [];
    $name = $file['name'] ?? null;
    $temp = $file['tmp_name'] ?? null;
    if (($file['error'] ?? null) === UPLOAD_ERR_INI_SIZE || ($file['size'] ?? 0) > IDE_UPLOAD_MAX_BYTES) {
        http_response_code(413);
        echo json_encode(['error' => 'Fayl yükləmə həddini aşır.']);
        exit;
    }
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
    if (!ideWorkspaceCanWrite($destination)) ideRejectWorkspaceWrite();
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

    $name = $path === $root ? 'workspace' : basename($path);
    $isDirectory = is_dir($path);
    $marker = false;
    $zipPath = null;
    try {
        if ($isDirectory) {
            $marker = tempnam(sys_get_temp_dir(), 'ide_zip_');
            if ($marker === false) throw new RuntimeException();
            $zipPath = $marker . '.zip';
            $archive = new PharData($zipPath);
            $quota = ['entries' => 0, 'bytes' => 0];
            addDirectoryToZip($archive, $path, $name, $quota);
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
            http_response_code($e instanceof LengthException ? 413 : 500);
            header('Content-Type: text/plain; charset=utf-8');
            echo $e instanceof LengthException ? 'Qovluq ZIP həddini aşır.' : 'Endirməni hazırlamaq mümkün olmadı.';
        }
    } finally {
        unset($archive);
        if ($zipPath !== null) @unlink($zipPath);
        if ($marker !== false) @unlink($marker);
    }
    exit;
}

function extractZipEntries(Traversable $entries, string $destination, array &$quota, int $depth = 0): void
{
    foreach ($entries as $entry) {
        $name = $entry->getFilename();
        if (!validFileName($name) || $entry->isLink()) {
            throw new RuntimeException();
        }

        $target = $destination . DIRECTORY_SEPARATOR . $name;
        if (!ideWorkspaceCanWrite($target)) {
            throw new DomainException('Blocked public workspace entry.');
        }
        if ($entry->isDir()) {
            countZipEntry($quota, 0, $depth);
            if (!@mkdir($target)) {
                throw new RuntimeException();
            }
            extractZipEntries(new FilesystemIterator($entry->getPathname()), $target, $quota, $depth + 1);
        } elseif ($entry->isFile()) {
            $size = $entry->getSize();
            countZipEntry($quota, $size, $depth);
            $input = @fopen($entry->getPathname(), 'rb');
            $output = $input === false ? false : @fopen($target, 'xb');
            if ($output === false) {
                if ($input !== false) fclose($input);
                throw new RuntimeException();
            }
            $copied = stream_copy_to_stream($input, $output, $size + 1);
            fclose($input);
            $closed = fclose($output);
            if ($copied !== $size || !$closed) {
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
    if (!$workspaceWritable) ideRejectWorkspaceWrite();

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
    $parent = transferPath(implode('/', $parts), $root, $prefix);
    if ($parent === false || !is_dir($parent)) {
        http_response_code(404);
        exit;
    }

    $base = rtrim($parent, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR;
    $source = $create ? null : transferPath($relative, $root, $prefix);
    if ($source === false) {
        http_response_code(404);
        exit;
    }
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
            if (!ideWorkspaceCanWrite($target) || !ideCanMutateTree($source)) ideRejectWorkspaceWrite();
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
        ideAudit('file_move');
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
        if (!ideWorkspaceCanWrite($target)) ideRejectWorkspaceWrite();
        if (!@mkdir($target)) {
            http_response_code(file_exists($target) || is_link($target) ? 409 : 403);
            exit;
        }
        try {
            $archive = new PharData($archivePath);
            if (!$archive->isFileFormat(Phar::ZIP)) {
                throw new RuntimeException();
            }
            $quota = ['entries' => 0, 'bytes' => 0];
            extractZipEntries($archive, $target, $quota);
            $parts[] = $folderName;
            echo json_encode(['path' => implode('/', $parts)], JSON_INVALID_UTF8_SUBSTITUTE);
        } catch (Throwable $e) {
            deleteDirectoryContents($target);
            @rmdir($target);
            if ($e instanceof DomainException) ideRejectWorkspaceWrite();
            http_response_code($e instanceof LengthException ? 413 : 422);
            echo json_encode(['error' => $e instanceof LengthException
                ? 'Arxiv ZIP ölçü, fayl sayı və ya qovluq dərinliyi həddini aşır.'
                : 'ZIP arxivini çıxarmaq mümkün olmadı.']);
        }
        exit;
    }
    $destination = $action === 'delete' ? null : $base . $name;
    if ($source !== null && !file_exists($source) && !is_link($source)) {
        http_response_code(404);
        exit;
    }
    if (($create && !ideWorkspaceCanWrite($destination))
        || ($action === 'rename' && (!ideWorkspaceCanWrite($destination) || !ideCanMutateTree($source)))
        || ($action === 'delete' && !ideCanMutateTree($source))) {
        ideRejectWorkspaceWrite();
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
    if ($action === 'delete' || $action === 'rename') ideAudit('file_' . $action);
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

    $path = transferPath($_GET['file'], $root, $prefix);
    if ($path === false || !is_file($path) || !is_readable($path)) {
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
        $version = $_POST['version'] ?? null;
        if (($_POST['action'] ?? '') !== 'save' || !is_string($updated) || strlen($updated) > $limit
            || strpos($updated, "\0") !== false || !preg_match('//u', $updated)
            || !is_string($version) || !preg_match('/^[a-f0-9]{64}$/D', $version)) {
            http_response_code(400);
            exit;
        }
        if (!ideCanSaveExistingFile($path, $workspaceWritable)) ideRejectWorkspaceWrite();

        $fileLock = lockFileOperations();
        if ($fileLock === false) {
            http_response_code(503);
            exit;
        }
        if (transferPath($_GET['file'], $root, $prefix) !== $path
            || !hash_equals(hash('sha256', $contents), $version)) {
            http_response_code(409);
            exit;
        }
        $status = replaceWorkspaceFile($path, $updated, $version);
        if ($status !== 200) {
            http_response_code($status);
            exit;
        }
        echo json_encode(['version' => hash('sha256', $updated)]);
        exit;
    }

    echo json_encode(['type' => 'text', 'contents' => $contents, 'version' => hash('sha256', $contents),
        'writable' => ideCanSaveExistingFile($path, $workspaceWritable)]);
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
    $directory = transferPath($folder, $root, $prefix);
    if ($directory === false || !is_dir($directory)) {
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
        $path = transferPath($folder === '' ? $name : $folder . '/' . $name, $root, $prefix);
        $listedPath = $path === false ? $directory . DIRECTORY_SEPARATOR . $name : $path;
        $folderEntry = is_dir($listedPath);
        $entry = [
            'name' => $name,
            'folder' => $folderEntry,
            'accessible' => $path !== false && is_readable($path) && preg_match('//u', $name) === 1,
        ];
        if ($folderEntry) {
            $folders[] = $entry;
        } else {
            $files[] = $entry;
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
    <title><?= $loggedIn ? 'IDE Z32' : 'Giriş' ?></title>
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
        .workspace-notice { margin: 0 0 .65rem; color: var(--muted); font-size: .84rem; }
        .navigation { display: flex; flex-wrap: wrap; gap: .35rem; }
        .navigation button { padding: .3rem .48rem; }
        .explorer-actions { margin-top: .55rem; }
        .move-controls { display: flex; flex-wrap: wrap; gap: .35rem; margin-top: .65rem; }
        #move-source { flex-basis: 100%; color: var(--accent); overflow-wrap: anywhere; font-size: .82rem; }
        #folder-error { margin: .55rem 0 0; font-size: .85rem; }
        #folder-scan-status { margin: .55rem 0 0; color: var(--muted); font-size: .82rem; }

        .tree, .tree ul { list-style: none; margin: 0; }
        .tree { flex: 1; min-height: 0; overflow: auto; padding: .55rem .55rem .8rem; }
        .tree ul { margin-left: .631rem; padding-left: .48rem; border-left: 1px solid var(--line); }
        .tree li { min-width: 0; }
        .tree button { display: flex; align-items: flex-start; gap: .42rem; width: 100%; min-width: 0; padding: .35rem .4rem; border: 0; border-radius: .35rem; background: transparent; color: var(--text); text-align: left; }
        .tree button:hover { background: var(--hover); }
        .tree button[aria-disabled="true"] { opacity: .65; cursor: default; }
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
        .editor-modes { display: inline-flex; gap: .2rem; align-self: flex-start; }
        .editor-modes [aria-pressed="true"] { background: var(--active); border-color: var(--accent); }
        #visual-preview { height: 100%; min-height: 14rem; display: flex; flex-direction: column; gap: .55rem; }
        #visual-preview p { margin: 0; color: var(--muted); font-size: .86rem; }
        .preview-options input { margin: 0 .3rem 0 0; accent-color: var(--accent); }
        .preview-options { display: flex; flex-wrap: wrap; gap: .4rem 1rem; color: var(--muted); font-size: .86rem; }
        #visual-frame { flex: 1; width: 100%; min-height: 0; box-sizing: border-box; border: 1px solid var(--line); border-radius: .45rem; background: #fff; }
        #visual-dialog { width: min(34rem, calc(100vw - 3rem)); box-sizing: border-box; padding: 1rem; border: 1px solid var(--line); border-radius: .65rem; color: var(--text); background: var(--panel); }
        #visual-dialog::backdrop { background: #070b12a6; }
        #visual-dialog label { display: block; margin-bottom: .45rem; font-weight: 600; }
        #visual-value { box-sizing: border-box; width: 100%; min-height: 6rem; padding: .55rem; color: var(--text); background: var(--canvas); border: 1px solid var(--line); border-radius: .35rem; font: inherit; }
        .visual-dialog-actions { display: flex; justify-content: flex-end; gap: .45rem; margin-top: .65rem; }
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
        <?php if ($account === null): ?>
            <p>Şifrə bərpası ilkin hesab quraşdırıldıqdan sonra aktiv olur.</p>
        <?php elseif (!$canReset): ?>
            <p>Şifrəni dəyişmək üçün giriş ayarlarını idarə edən server konfiqurasiyasını və ya ide.php faylını yeniləyin.</p>
        <?php elseif (($_SESSION['password_reset_verified']['expires'] ?? 0) > time()
            && ($_SESSION['password_reset_verified']['version'] ?? '') === $account['version']): ?>
            <form class="reset-form" method="post" action="<?= $pageUrl ?>?rst=resetpassword">
                <input type="hidden" name="csrf" value="<?= $csrf ?>">
                <label>İstifadəçi adı
                    <input name="new_username" autocomplete="username" maxlength="128"
                        value="<?= htmlspecialchars(is_string($_POST['new_username'] ?? null) ? $_POST['new_username'] : $account['username'], ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?>" required>
                </label>
                <label>Yeni şifrə
                    <input type="password" name="new_password" autocomplete="new-password" minlength="15" maxlength="72" required>
                </label>
                <label>Yeni şifrəni təkrar yaz
                    <input type="password" name="confirm_password" autocomplete="new-password" minlength="15" maxlength="72" required>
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
        <?php if ($canReset): ?>
            <form class="reset-form" method="post" action="<?= $pageUrl ?>?rst=resetpassword">
                <input type="hidden" name="csrf" value="<?= $csrf ?>">
                <button class="icon-button" type="submit" name="action" value="send-reset-code">Bərpa kodunu göndər</button>
            </form>
        <?php endif; ?>
        <p class="reset-link"><a href="<?= $pageUrl ?>">Girişə qayıt</a></p>
    </main>
<?php elseif ($loggedIn && $root === null): ?>
    <main>
        <h1>İş qovluğu əlçatan deyil</h1>
        <p>IDE_WORKSPACE_PATH ayarına PHP-nin oxuya bildiyi mövcud layihə qovluğunun tam yolunu yazın. Veb qovluğunu yalnız oxumaq üçün IDE_ALLOW_PUBLIC_READ ayarını aktiv edin. Redaktə üçün veb kökündən kənar qovluq seçin.</p>
        <form method="post" action="<?= $pageUrl ?>">
            <input type="hidden" name="csrf" value="<?= $csrf ?>">
            <button class="icon-button" type="submit" name="action" value="logout"><?= ideIcon('logout') ?>Çıxış et</button>
        </form>
    </main>
<?php elseif ($loggedIn): ?>
<div class="ide-shell">
    <header class="ide-header">
        <h1>IDE Z32</h1>
        <form method="post" action="<?= $pageUrl ?>">
            <input type="hidden" name="csrf" value="<?= $csrf ?>">
            <button class="icon-button" type="submit" name="action" value="logout"><?= ideIcon('logout') ?>Çıxış et</button>
        </form>
    </header>
    <div class="ide-layout">
        <aside class="explorer" id="explorer-panel" aria-labelledby="explorer-title">
          <div class="explorer-header">
            <h2 id="explorer-title">Fayllar və qovluqlar</h2>
            <?php if (!$workspaceWritable): ?>
                <p class="workspace-notice"><?= IDE_ALLOW_PUBLIC_STATIC_EDIT && IDE_ALLOW_PUBLIC_READ
                    ? 'Veb qovluğunda mövcud statik faylları redaktə etmək olar.'
                    : 'Yalnız oxuma rejimi.' ?></p>
            <?php endif; ?>
            <div class="navigation">
                <button class="icon-button" id="back" type="button" disabled><?= ideIcon('back') ?>Geri</button>
                <button class="icon-button" id="forward" type="button" disabled><?= ideIcon('forward') ?>İrəli</button>
                <button class="icon-button" id="up" type="button" disabled><?= ideIcon('up') ?>Üst qovluq</button>
            </div>
            <div class="navigation explorer-actions">
                <button class="icon-button" id="refresh-folder" type="button" aria-controls="file-tree">Siyahını yenilə</button>
                <button class="icon-button" id="scan-project" type="button" aria-describedby="folder-scan-status">Layihəni skan et</button>
            </div>
            <div id="move-controls" class="move-controls" hidden>
                <span id="move-source" role="status"></span>
                <button class="icon-button" id="move-here" type="button"><?= ideIcon('move') ?>Bura köçür</button>
                <button class="icon-button" id="cancel-move" type="button">Ləğv et</button>
            </div>
            <p id="folder-error" role="alert" hidden></p>
            <p id="folder-scan-status" role="status"></p>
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
                    <div id="editor-modes" class="editor-modes" role="group" aria-label="Redaktor rejimi" hidden>
                        <button id="code-mode" class="icon-button" type="button" aria-pressed="true"><?= ideIcon('html') ?>Kod</button>
                        <button id="visual-mode" class="icon-button" type="button" aria-pressed="false"><?= ideIcon('image') ?>Önizləmə</button>
                    </div>
                    <button class="icon-button" id="save-file" type="button" aria-keyshortcuts="Control+S Meta+S" title="Ctrl+S / ⌘S" hidden><?= ideIcon('save') ?>Saxla</button>
                    <button class="icon-button" id="upload-file" type="button"<?= $workspaceWritable ? '' : ' hidden' ?> disabled><?= ideIcon('upload') ?>Yüklə</button>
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
                <section id="visual-preview" aria-label="HTML önizləmə" hidden>
                    <p id="visual-edit-hint" hidden>Mətni və ya şəkli dəyişmək üçün üzərinə kliklə.</p>
                    <div class="preview-options">
                        <label><input id="preview-scripts" type="checkbox">Səhifənin JavaScript kodunu işlət</label>
                        <label><input id="preview-network" type="checkbox">Xarici resursları yüklə</label>
                    </div>
                    <p id="preview-resource-status" role="status" hidden></p>
                    <p id="preview-edit-status" role="status" hidden></p>
                    <iframe id="visual-frame" title="HTML səhifəsinin önizləməsi" sandbox="allow-scripts" referrerpolicy="no-referrer"></iframe>
                </section>
            </div>
            <div class="panel-divider" id="terminal-divider" role="separator" aria-label="Terminalın hündürlüyü" aria-controls="terminal-panel" aria-orientation="horizontal" tabindex="0"></div>
            <section class="terminal" id="terminal-panel" aria-labelledby="terminal-title">
                <h2 id="terminal-title">Terminal <span id="terminal-directory"></span></h2>
                <div class="terminal-screen" id="terminal-screen">
                    <pre id="terminal-output" role="log" aria-label="Terminal çıxışı">İş qovluğunda mövcud əmrlər üçün help yazın.&#10;</pre>
                    <div class="terminal-line">
                        <span class="terminal-chevron" aria-hidden="true">&gt;</span>
                        <span id="terminal-command" role="textbox" aria-label="Terminal komandası" aria-disabled="true" tabindex="0" contenteditable="false" spellcheck="false"></span>
                    </div>
                </div>
            </section>
        </section>
    </div>
</div>
    <dialog id="visual-dialog">
        <form id="visual-edit-form">
            <label id="visual-label" for="visual-value">Mətni dəyiş</label>
            <textarea id="visual-value"></textarea>
            <div class="visual-dialog-actions">
                <button id="visual-cancel" class="icon-button" type="button">Ləğv et</button>
                <button class="icon-button" type="submit">Tətbiq et</button>
            </div>
        </form>
    </dialog>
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
        const workspaceWritable = <?= json_encode($workspaceWritable) ?>;
        const tree = document.getElementById('file-tree');
        const pathLabel = document.getElementById('folder-path');
        const folderError = document.getElementById('folder-error');
        const back = document.getElementById('back');
        const forward = document.getElementById('forward');
        const up = document.getElementById('up');
        const rootPath = '/';
        const visits = [''];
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
        const editorModes = document.getElementById('editor-modes');
        const codeMode = document.getElementById('code-mode');
        const visualMode = document.getElementById('visual-mode');
        const codeEditor = fileEditor.closest('.code-editor');
        const visualPreview = document.getElementById('visual-preview');
        const visualFrame = document.getElementById('visual-frame');
        const previewScripts = document.getElementById('preview-scripts');
        const previewNetwork = document.getElementById('preview-network');
        const previewResourceStatus = document.getElementById('preview-resource-status');
        const previewEditStatus = document.getElementById('preview-edit-status');
        const visualDialog = document.getElementById('visual-dialog');
        const visualLabel = document.getElementById('visual-label');
        const visualValue = document.getElementById('visual-value');
        let previewModel = null;
        let visualSelection = null;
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
        let terminalDirectory = null;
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
            writeTerminal('/' + (terminalDirectory ?? folder) + '> ' + command + '\n');
            try {
                const parameters = new URLSearchParams({ csrf, folder, command });
                if (terminalDirectory !== null) parameters.set('cwd', terminalDirectory);
                const response = await fetch(pageUrl + '?terminal=1', {
                    method: 'POST',
                    body: parameters
                });
                if (response.status === 401) return window.location.replace(pageUrl);
                if (!response.ok || !response.body) throw new Error();

                const reader = response.body.getReader();
                const eventDecoder = new TextDecoder();
                const outputDecoders = { stdout: new TextDecoder(), stderr: new TextDecoder() };
                let pending = '';
                let output = '';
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
                        if (typeof message.cwd === 'string') {
                            terminalDirectory = message.cwd;
                            terminalDirectoryLabel.textContent = '/' + terminalDirectory;
                        }
                        if (message.channel) {
                            const bytes = Uint8Array.from(atob(message.data), char => char.charCodeAt(0));
                            output += outputDecoders[message.channel].decode(bytes, { stream: true });
                        }
                        if ('code' in message) result = message;
                    }
                    if (done) break;
                }
                for (const decoder of Object.values(outputDecoders)) output += decoder.decode();
                output = output.replace(/\r\n?/g, '\n');
                if (output) writeTerminal(output.endsWith('\n') ? output : output + '\n');
                if (!result) throw new Error();
                if (result.truncated) writeTerminal('Çıxış həddə çatdığı üçün qısaldıldı.\n');
                writeTerminal('Çıxış kodu: ' + result.code + '\n\n');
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
                if (status === 413) {
                    uploadStatus.textContent = 'Fayl yükləmə həddini aşır.';
                    return;
                }
                if (status < 200 || status >= 300) throw new Error();
                uploadStatus.textContent = '“' + file.name + '” yükləndi.';
                invalidateFolderScan();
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
            const link = document.createElement('a');
            link.href = pageUrl + '?download=' + encodeURIComponent(path);
            link.download = '';
            document.body.append(link);
            link.click();
            link.remove();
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
            if (!workspaceWritable) return;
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
                        if (response.status === 403) {
                            invalidateFolderScan();
                            await showFolder(visits[position]);
                        }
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

                invalidateFolderScan();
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
                    updateUnsavedWarning();
                    fileName.hidden = fileEditor.hidden = saveFile.hidden = true;
                    hideCodeColors();
                    setEditorMode('code');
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

        function escapeVisualText(value) {
            return value.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;');
        }

        function escapeVisualAttribute(value) {
            return escapeVisualText(value).replaceAll('"', '&quot;');
        }

        function annotateHtml(source, marker) {
            const tags = /<!--[\s\S]*?(?:-->|$)|<![^>]*>|<\/?[a-z][\w:-]*(?:[^"'<>]|"[^"]*"|'[^']*')*>/gi;
            const raw = new Set(['script', 'style', 'title', 'textarea', 'xmp', 'iframe', 'noembed', 'noframes', 'noscript', 'svg', 'math']);
            const entries = [];
            const output = [];
            const resources = [];
            let cursor = 0;
            let token;

            function addText(end) {
                const text = source.slice(cursor, end);
                const start = text.search(/\S/);
                if (start < 0) {
                    output.push(text);
                    return;
                }
                output.push('<!--' + marker + entries.length + '-->', text);
                entries.push({ type: 'text', start: cursor + start, end: cursor + text.trimEnd().length });
            }

            while ((token = tags.exec(source))) {
                const markup = token[0];
                const name = markup.match(/^<([a-z][\w:-]*)/i)?.[1].toLowerCase();
                addText(token.index);
                cursor = tags.lastIndex;
                if (name === 'plaintext') {
                    output.push(source.slice(token.index));
                    cursor = source.length;
                    break;
                }
                if (raw.has(name)) {
                    const close = new RegExp('</' + name + '\\s*>', 'ig');
                    close.lastIndex = cursor;
                    const ending = close.exec(source);
                    if (name === 'script') resources.push({ index: output.length, kind: 'tag' });
                    output.push(markup);
                    const bodyStart = cursor;
                    cursor = ending ? close.lastIndex : source.length;
                    tags.lastIndex = cursor;
                    if (name === 'style' && ending) {
                        resources.push({ index: output.length, kind: 'css' });
                        output.push(source.slice(bodyStart, ending.index), ending[0]);
                    } else {
                        output.push(source.slice(bodyStart, cursor));
                    }
                    if (!ending) break;
                } else if (name === 'img') {
                    const start = token.index + 4;
                    const attributes = /[^\s"'<>\/=]+(?:\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+))?/g;
                    const src = [...markup.slice(4, -1).matchAll(attributes)]
                        .find(attribute => /^src(?:\s*=|$)/i.test(attribute[0]));
                    entries.push({
                        type: 'image',
                        start: src ? start + src.index : start,
                        end: src ? start + src.index + src[0].length : start
                    });
                    resources.push({ index: output.length, kind: 'tag' });
                    output.push(markup.slice(0, 4) + ' data-' + marker + '="' + (entries.length - 1) + '"' + markup.slice(4));
                } else if (!/^<!doctype\b/i.test(markup) && name !== 'base'
                    && !(name === 'meta' && /\bhttp-equiv\s*=/i.test(markup))) {
                    if (name === 'link') resources.push({ index: output.length, kind: 'tag' });
                    output.push(markup);
                }
            }
            addText(source.length);
            return { output, resources, entries };
        }

        function localPreviewPaths(reference, owner, context) {
            if (!reference || /^(?:[a-z][a-z\d+.-]*:|\/\/|\\|[#?])/i.test(reference)) return [];
            try {
                if (reference.startsWith('/')) {
                    const url = new URL(reference, 'https://ide-preview.invalid');
                    const path = url.pathname.slice(1).split('/').map(decodeURIComponent).join('/');
                    const paths = [];
                    let folder = parentOf(context.page);
                    while (true) {
                        paths.push(folder ? folder + '/' + path : path);
                        if (!folder) break;
                        folder = parentOf(folder);
                    }
                    return paths;
                }
                const base = owner.split('/').map(encodeURIComponent).join('/');
                const url = new URL(reference, 'https://ide-preview.invalid/' + base);
                return [url.pathname.slice(1).split('/').map(decodeURIComponent).join('/')];
            } catch {
                return [];
            }
        }

        function fetchPreviewAsset(path, context) {
            if (!context.assets.has(path)) {
                if (context.assets.size >= 128) {
                    context.limited = true;
                    return Promise.resolve(null);
                }
                context.assets.set(path, fetch(pageUrl + '?preview-asset=' + encodeURIComponent(path)).then(async response => {
                    if (!response.ok) return null;
                    const type = (response.headers.get('Content-Type') ?? '').split(';', 1)[0].trim().toLowerCase();
                    const data = await response.blob();
                    if (context.bytes + data.size > 32 * 1024 * 1024) {
                        context.limited = true;
                        return null;
                    }
                    context.bytes += data.size;
                    return { type, data };
                }).catch(() => null));
            }
            return context.assets.get(path);
        }

        async function findPreviewAsset(paths, context, type) {
            for (const path of paths) {
                const file = await fetchPreviewAsset(path, context);
                if (file && type.test(file.type)) return { path, file };
            }
            return null;
        }

        function previewDataUrl(blob) {
            return new Promise((resolve, reject) => {
                const reader = new FileReader();
                reader.onload = () => resolve(reader.result);
                reader.onerror = reject;
                reader.readAsDataURL(blob);
            });
        }

        function unwrapCssUrl(value) {
            const token = value.replace(/^url\(\s*|\s*\)$/gi, '').trim();
            return token.replace(/^(['"])([\s\S]*)\1$/, '$2').replace(/\\(?:([\da-f]{1,6})\s?|([^\r\n]))/gi,
                (_, code, escaped) => {
                    if (!code) return escaped;
                    const point = parseInt(code, 16);
                    return point > 0 && point <= 0x10ffff ? String.fromCodePoint(point) : '\uFFFD';
                });
        }

        async function rewritePreviewCss(css, owner, context, ancestors = []) {
            if (ancestors.length > 16) {
                context.limited = true;
                return '';
            }
            const references = /\/\*[\s\S]*?(?:\*\/|$)|(?<rule>@import\s+)(?<imported>url\(\s*(?:"(?:\\[\s\S]|[^"\\])*"|'(?:\\[\s\S]|[^'\\])*'|(?:\\[\s\S]|[^)\\])*)\s*\)|"(?:\\[\s\S]|[^"\\])*"|'(?:\\[\s\S]|[^'\\])*')|(?<asset>\burl\(\s*(?:"(?:\\[\s\S]|[^"\\])*"|'(?:\\[\s\S]|[^'\\])*'|(?:\\[\s\S]|[^)\\])*)\s*\))|"(?:\\[\s\S]|[^"\\])*"|'(?:\\[\s\S]|[^'\\])*'/gi;
            const tokens = [...css.matchAll(references)].filter(match => match.groups.imported || match.groups.asset);
            const replacements = await Promise.all(tokens.map(async match => {
                const { rule, imported, asset } = match.groups;
                const reference = unwrapCssUrl(imported || asset);
                const paths = localPreviewPaths(reference, owner, context);
                if (paths.length === 0) return match[0];
                try {
                    const resolved = await findPreviewAsset(paths, context,
                        imported ? /^text\/css$/ : /^(?:image\/|font\/|application\/vnd\.ms-fontobject$)/);
                    if (resolved && imported) {
                        const { file, path } = resolved;
                        if (ancestors.includes(path)) return rule + 'url("data:text/css,")';
                        const nested = await rewritePreviewCss(await file.data.text(), path, context, [...ancestors, path]);
                        return rule + 'url("data:text/css;charset=utf-8,' + encodeURIComponent(nested) + '")';
                    }
                    if (resolved) {
                        const fragment = new URL(reference, 'https://ide-preview.invalid/').hash;
                        return 'url("' + await previewDataUrl(resolved.file.data) + fragment + '")';
                    }
                } catch {}
                context.missing = true;
                return (rule ?? '') + 'url("")';
            }));
            let result = '';
            let cursor = 0;
            tokens.forEach((match, index) => {
                result += css.slice(cursor, match.index) + replacements[index];
                cursor = match.index + match[0].length;
            });
            return result + css.slice(cursor);
        }

        async function loadLocalPreviewAsset(markup, path, context) {
            const template = document.createElement('template');
            template.innerHTML = markup;
            const tag = template.content.firstElementChild;
            const script = tag?.localName === 'script';
            const image = tag?.localName === 'img';
            const stylesheet = tag?.localName === 'link'
                && tag.getAttribute('rel')?.toLowerCase().split(/\s+/).includes('stylesheet');
            if ((!script && !image && !stylesheet) || (script && !context.scripts)) return markup;
            const attribute = stylesheet ? 'href' : 'src';
            const reference = tag.getAttribute(attribute)?.trim();
            try {
                const candidates = localPreviewPaths(reference, path, context);
                if (candidates.length === 0) return markup;
                let dataUrl;
                if (script) {
                    for (const candidate of candidates.filter(file => /\.(?:[mc]?js)$/i.test(file))) {
                        const asset = await fetchPreviewAsset(candidate, context);
                        if (asset?.type !== 'text/javascript') continue;
                        dataUrl = 'data:text/javascript;charset=utf-8,' + encodeURIComponent(await asset.data.text());
                        break;
                    }
                } else {
                    const resolved = await findPreviewAsset(candidates, context, image ? /^image\// : /^text\/css$/);
                    if (resolved && image) {
                        const { file } = resolved;
                        dataUrl = await previewDataUrl(file.data) + new URL(reference, 'https://ide-preview.invalid/').hash;
                        tag.setAttribute('data-' + context.marker + 'source', tag.getAttribute('src'));
                        tag.removeAttribute('srcset');
                    } else if (resolved) {
                        const { path: assetPath, file } = resolved;
                        const contents = await rewritePreviewCss(await file.data.text(), assetPath, context, [assetPath]);
                        dataUrl = 'data:text/css;charset=utf-8,' + encodeURIComponent(contents);
                    }
                }
                if (!dataUrl) {
                    context.missing = true;
                    return markup;
                }
                tag.setAttribute(attribute, dataUrl);
                tag.removeAttribute('integrity');
                tag.removeAttribute('crossorigin');
                const html = tag.outerHTML;
                return script ? html.slice(0, html.indexOf('>') + 1) : html;
            } catch {
                return markup;
            }
        }

        async function renderVisualPreview(scroll = null) {
            if (!openedFile || visualPreview.hidden) return;
            const source = fileEditor.value;
            const marker = 'idez-' + crypto.getRandomValues(new Uint32Array(2)).join('-') + '-';
            const parsed = annotateHtml(source, marker);
            previewModel?.port?.close();
            previewResourceStatus.hidden = true;
            previewEditStatus.hidden = true;
            const model = { entries: parsed.entries, source, marker, file: openedFile, port: null };
            previewModel = model;
            const context = { assets: new Map(), page: model.file.path, marker, scripts: previewScripts.checked, bytes: 0, limited: false, missing: false };
            await Promise.all(parsed.resources.map(async ({ index, kind }) => {
                const original = parsed.output[index];
                parsed.output[index] = kind === 'css'
                    ? (await rewritePreviewCss(original, model.file.path, context)).replace(/<\/style/gi, '\\3C /style')
                    : await loadLocalPreviewAsset(original, model.file.path, context);
            }));
            if (previewModel !== model) return;
            if (context.limited || context.missing) {
                previewResourceStatus.textContent = context.limited
                    ? 'Önizləmə resurslarının ölçü və ya say həddi aşılıb.'
                    : 'Bəzi yerli resurslar iş qovluğunda tapılmadı.';
                previewResourceStatus.hidden = false;
            }
            const network = previewNetwork.checked ? ' https: http:' : '';
            const nonce = context.scripts ? '' : btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(16))));
            const scriptPolicy = context.scripts ? "data: blob: 'unsafe-inline'" + network : "'nonce-" + nonce + "'";
            const policy = "default-src 'none'; script-src " + scriptPolicy + '; '
                + "style-src data: blob: 'unsafe-inline'" + network + '; img-src data: blob:' + network + '; '
                + 'font-src data:' + network + '; media-src data: blob:' + network + '; '
                + "connect-src " + (network || "'none'") + "; base-uri 'none'; form-action 'none'";
            const bridge = '(' + visualPreviewBridge.toString() + ')(' + JSON.stringify(marker) + ','
                + JSON.stringify(window.location.origin) + ',' + JSON.stringify(scroll) + ');';
            visualFrame.srcdoc = '<!doctype html><meta http-equiv="Content-Security-Policy" content="' + policy + '">'
                + '<script' + (nonce ? ' nonce="' + nonce + '"' : '') + '>' + bridge + '</' + 'script>' + parsed.output.join('');
            setTimeout(() => {
                if (previewModel !== model || model.port) return;
                previewEditStatus.textContent = 'Önizləmədə redaktə bağlantısı qurulmadı. Kod rejimindən istifadə edin.';
                previewEditStatus.hidden = false;
            }, 2000);
        }

        function setEditorMode(mode) {
            const canPreview = openedFile !== null && /\.html?$/i.test(openedFile.path);
            const visual = canPreview && mode === 'visual';
            document.getElementById('visual-edit-hint').hidden = !openedFile?.writable;
            editorModes.hidden = !canPreview;
            codeMode.setAttribute('aria-pressed', String(!visual));
            visualMode.setAttribute('aria-pressed', String(visual));
            codeEditor.hidden = visual;
            visualPreview.hidden = !visual;
            if (visual) {
                hideCodeColors();
                renderVisualPreview();
            } else {
                if (previewModel !== null) {
                    previewModel.port?.close();
                    visualFrame.removeAttribute('srcdoc');
                }
                previewModel = null;
                scheduleCodeColors();
            }
        }

        codeMode.addEventListener('click', () => setEditorMode('code'));
        visualMode.addEventListener('click', () => setEditorMode('visual'));
        previewScripts.addEventListener('change', () => renderVisualPreview());
        previewNetwork.addEventListener('change', () => renderVisualPreview());
        document.getElementById('visual-cancel').addEventListener('click', () => visualDialog.close());
        visualDialog.addEventListener('close', () => { visualSelection = null; });

        // This function runs inside the opaque-origin iframe, before the page scripts.
        function visualPreviewBridge(marker, parentOrigin, scroll) {
            const channel = new MessageChannel();
            const send = channel.port1.postMessage.bind(channel.port1);
            window.parent.postMessage(marker, parentOrigin, [channel.port2]);
            if (scroll) window.addEventListener('load', () => window.scrollTo(scroll.x, scroll.y), { once: true });

            function textIndex(node) {
                const comment = node?.previousSibling;
                if (node?.nodeType !== Node.TEXT_NODE || comment?.nodeType !== Node.COMMENT_NODE
                    || !comment.data.startsWith(marker)) return null;
                return Number(comment.data.slice(marker.length));
            }

            document.addEventListener('click', event => {
                if (!event.isTrusted) return;
                const target = event.target;
                const image = target.closest?.('img[data-' + marker + ']');
                let index;
                let value;
                if (image) {
                    index = Number(image.getAttribute('data-' + marker));
                    value = image.getAttribute('data-' + marker + 'source') ?? image.getAttribute('src') ?? '';
                } else {
                    let text = document.caretPositionFromPoint?.(event.clientX, event.clientY)?.offsetNode
                        ?? document.caretRangeFromPoint?.(event.clientX, event.clientY)?.startContainer;
                    index = textIndex(text);
                    if (index === null || !target.contains(text)) {
                        index = null;
                        if (target !== document.body && target !== document.documentElement) {
                            const walker = document.createTreeWalker(target, NodeFilter.SHOW_TEXT);
                            while ((text = walker.nextNode())) {
                                if (text.parentElement.getClientRects().length && (index = textIndex(text)) !== null) break;
                            }
                        }
                    }
                    value = index === null ? undefined : text?.data?.trim();
                }
                if (!Number.isInteger(index) || typeof value !== 'string') {
                    if (target.closest?.('a[href]')) event.preventDefault();
                    send({ type: 'unmapped' });
                    return;
                }
                event.preventDefault();
                event.stopImmediatePropagation();
                send({ type: 'edit', index, value, x: window.scrollX, y: window.scrollY });
            }, true);
            document.addEventListener('keydown', event => {
                if (event.isTrusted && (event.ctrlKey || event.metaKey) && !event.altKey && !event.shiftKey && event.key.toLowerCase() === 's') {
                    event.preventDefault();
                    send({ type: 'save' });
                }
            }, true);
        }

        window.addEventListener('message', event => {
            const model = previewModel;
            if (!model || model.port || event.source !== visualFrame.contentWindow || event.origin !== 'null'
                || event.data !== model.marker || event.ports.length !== 1) return;
            model.port = event.ports[0];
            previewEditStatus.hidden = true;
            model.port.onmessage = ({ data }) => {
                if (model !== previewModel || model.file !== openedFile || visualPreview.hidden || !data) return;
                if (data.type === 'unmapped') {
                    previewEditStatus.textContent = 'Bu hissənin HTML mənbəyində redaktə edilə bilən mətni və ya şəkli tapılmadı.';
                    previewEditStatus.hidden = false;
                    return;
                }
                if (data.type === 'save') {
                    saveFile.click();
                    return;
                }
                if (!model.file.writable || data.type !== 'edit' || visualDialog.open || !Number.isInteger(data.index)
                    || typeof data.value !== 'string' || data.value.length > model.source.length) return;
                const entry = model.entries[data.index];
                if (!entry) return;
                previewEditStatus.hidden = true;
                visualSelection = { entry, model, value: data.value, scroll: { x: Number(data.x) || 0, y: Number(data.y) || 0 } };
                visualLabel.textContent = entry.type === 'image' ? 'Şəklin ünvanını dəyiş' : 'Mətni dəyiş';
                visualValue.value = data.value;
                visualDialog.showModal();
                visualValue.select();
            };
        });

        document.getElementById('visual-edit-form').addEventListener('submit', event => {
            event.preventDefault();
            const selection = visualSelection;
            if (!selection || selection.model !== previewModel || selection.model.file !== openedFile
                || selection.model.source !== fileEditor.value) {
                visualDialog.close();
                return;
            }
            const { entry, model, value } = selection;
            const updated = visualValue.value;
            visualDialog.close();
            if (updated === value) return;
            const replacement = entry.type === 'image'
                ? (entry.start === entry.end ? ' ' : '') + 'src="' + escapeVisualAttribute(updated.trim()) + '"'
                : escapeVisualText(updated);
            fileEditor.value = model.source.slice(0, entry.start) + replacement + model.source.slice(entry.end);
            fileEditor.dispatchEvent(new Event('input'));
            renderVisualPreview(selection.scroll);
        });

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
                if (fileEditor.hidden || !visualPreview.hidden || !pattern || source.length > 250000) {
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
            if (!visualPreview.hidden) renderVisualPreview();
            scheduleCodeColors();
        }

        function warnUnsavedChanges(event) {
            event.preventDefault();
            event.returnValue = '';
        }

        function updateUnsavedWarning() {
            if (openedFile && fileEditor.value !== openedFile.saved) {
                window.addEventListener('beforeunload', warnUnsavedChanges);
            } else {
                window.removeEventListener('beforeunload', warnUnsavedChanges);
            }
        }

        function serializeEditorText(file, value) {
            const oldLines = file.saved.split('\n');
            const lines = value.split('\n');
            const endings = file.endings;
            const fallback = endings[0] ?? '\n';
            let prefix = 0;
            while (prefix < oldLines.length && prefix < lines.length && oldLines[prefix] === lines[prefix]) prefix++;
            let suffix = 0;
            while (suffix < oldLines.length - prefix && suffix < lines.length - prefix
                && oldLines[oldLines.length - suffix - 1] === lines[lines.length - suffix - 1]) suffix++;
            const nextEndings = [];
            const parts = [];
            for (let i = 0; i < lines.length; i++) {
                parts.push(lines[i]);
                if (i + 1 === lines.length) break;
                const oldIndex = i >= lines.length - suffix ? oldLines.length - lines.length + i : i;
                const ending = (i < prefix || i >= lines.length - suffix || oldLines.length === lines.length)
                    ? endings[oldIndex] ?? fallback : fallback;
                nextEndings.push(ending);
                parts.push(ending);
            }
            return { contents: parts.join(''), endings: nextEndings };
        }

        async function openFile(path, fromFileOperation = false) {
            if (openedFile?.saving || managing && !fromFileOperation) return;
            if (openedFile && fileEditor.value !== openedFile.saved
                && !window.confirm('Saxlanmamış dəyişikliklər var. Başqa fayl açılsın?')) return;

            const currentRequest = ++fileRequest;
            openedFile = null;
            updateUnsavedWarning();
            previewScripts.checked = false;
            previewNetwork.checked = false;
            setEditorMode('code');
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
                    const endings = file.contents.match(/\r\n|\r|\n/g) ?? [];
                    openedFile = { path, version: file.version, writable: file.writable === true,
                        saved: fileEditor.value, endings, saving: false };
                    fileEditor.hidden = false;
                    fileEditor.readOnly = !openedFile.writable;
                    saveFile.hidden = !openedFile.writable;
                    saveFile.disabled = true;
                    setEditorMode('code');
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
            updateUnsavedWarning();
            scheduleCodeColors();
        });

        document.addEventListener('keydown', event => {
            if ((!event.ctrlKey && !event.metaKey) || event.altKey || event.shiftKey
                || event.key.toLowerCase() !== 's' || !openedFile) return;
            event.preventDefault();
            if (event.repeat) return;
            if (visualDialog.open) document.getElementById('visual-edit-form').requestSubmit();
            saveFile.click();
        });

        saveFile.addEventListener('click', async () => {
            const file = openedFile;
            if (!file?.writable || file.saving || managing || fileEditor.value === file.saved) return;
            const value = fileEditor.value;
            const serialized = serializeEditorText(file, value);
            file.saving = true;
            saveFile.disabled = true;
            fileStatusText('Saxlanılır…');
            try {
                const response = await fetch(fileUrl(file.path), {
                    method: 'POST',
                    body: new URLSearchParams({
                        action: 'save', csrf, version: file.version,
                        contents: serialized.contents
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
                if (response.status === 403) {
                    fileStatusText('Bu fayla yazma icazəsi yoxdur.');
                    return;
                }
                if (!response.ok) throw new Error();
                file.version = (await response.json()).version;
                file.saved = value;
                file.endings = serialized.endings;
                updateUnsavedWarning();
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

        const folderScanStatus = document.getElementById('folder-scan-status');
        const scanProjectButton = document.getElementById('scan-project');
        const scannedFolders = new Map();
        let folderScanRevision = 0;
        let activeFolderScan = null;

        function invalidateFolderScan() {
            folderScanRevision++;
            scannedFolders.clear();
        }

        async function fetchFolderEntries(path, signal) {
            const response = await fetch(pageUrl + '?folder=' + encodeURIComponent(path), { signal, cache: 'no-store' });
            if (response.status === 401) {
                window.location.replace(pageUrl);
                return null;
            }
            if (!response.ok) throw new Error('Folder request failed');
            return response.json();
        }

        async function scanProject(rootEntries = null) {
            if (activeFolderScan) return;
            invalidateFolderScan();
            const controller = new AbortController();
            activeFolderScan = controller;
            scanProjectButton.textContent = 'Skanı dayandır';
            const pending = [{ path: '', entries: rootEntries }];
            let folders = 0;
            let files = 0;
            let skipped = 0;
            const updateStatus = message => {
                folderScanStatus.textContent = message + ' ' + folders + ' qovluq oxundu, '
                    + files + ' fayl tapıldı.' + (skipped ? ' ' + skipped + ' qovluq oxunmadı.' : '');
            };
            updateStatus('Skan gedir…');
            try {
                while (pending.length && !controller.signal.aborted) {
                    const { path, entries: known } = pending.pop();
                    const revision = folderScanRevision;
                    try {
                        const entries = known ?? await fetchFolderEntries(path, controller.signal);
                        if (entries === null || controller.signal.aborted) break;
                        if (path && revision === folderScanRevision && scannedFolders.size < 256 && entries.length <= 512) {
                            scannedFolders.set(path, entries);
                        }
                        folders++;
                        for (let index = entries.length - 1; index >= 0; index--) {
                            const entry = entries[index];
                            if (!entry.folder) {
                                files++;
                            } else if (entry.accessible === false) {
                                skipped++;
                            } else {
                                pending.push({ path: path ? path + '/' + entry.name : entry.name });
                            }
                        }
                    } catch {
                        if (controller.signal.aborted) break;
                        if (path === '') {
                            folderScanStatus.textContent = 'İş qovluğu oxunmadı. Skanı yenidən başladın.';
                            return;
                        }
                        skipped++;
                    }
                    if (folders === 1 || (folders + skipped) % 24 === 0) updateStatus('Skan gedir…');
                }
                updateStatus(controller.signal.aborted ? 'Skan dayandırıldı.' : 'Skan tamamlandı.');
            } finally {
                activeFolderScan = null;
                scanProjectButton.disabled = false;
                scanProjectButton.textContent = 'Layihəni skan et';
            }
        }

        async function showFolder(path, historyPosition = null, fresh = false) {
            const currentRequest = ++request;
            const segments = path === '' ? [] : path.split('/');
            const branches = ['', ...segments.map((_, index) => segments.slice(0, index + 1).join('/'))];
            folderError.hidden = true;
            tree.setAttribute('aria-busy', 'true');

            try {
                const levels = await Promise.all(branches.map(async branch => {
                    if (!fresh && scannedFolders.has(branch)) {
                        const entries = scannedFolders.get(branch);
                        scannedFolders.delete(branch);
                        return entries;
                    }
                    return fetchFolderEntries(branch);
                }));
                if (currentRequest !== request || levels.includes(null)) return;

                const content = document.createDocumentFragment();
                let list = content;
                levels.forEach((entries, depth) => {
                    let nextList;
                    const children = entries;
                    const nextSegment = segments[depth];
                    if (nextSegment !== undefined && !children.some(entry =>
                        entry.folder && entry.name === nextSegment && entry.accessible !== false)) {
                        throw new Error('Folder path changed');
                    }
                    if (children.length === 0) {
                        const empty = document.createElement('li');
                        empty.textContent = 'Qovluq boşdur.';
                        list.append(empty);
                    }
                    for (const entry of children) {
                        const item = document.createElement('li');
                        const label = document.createElement('button');
                        const entryPath = branches[depth] ? branches[depth] + '/' + entry.name : entry.name;
                        const accessible = entry.accessible !== false;
                        const expanded = accessible && entry.folder && entryPath === branches[depth + 1];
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
                            if (accessible) {
                                showMenu(event, entryPath, entry.folder);
                            }
                        });
                        if (!accessible) {
                            label.setAttribute('aria-disabled', 'true');
                            label.title = 'Bu element qorunur və ya oxuma icazəsi yoxdur.';
                            label.setAttribute('aria-label', entry.name + ' — ' + label.title);
                        } else if (entry.folder) {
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
                if (terminalDirectory === null) terminalDirectoryLabel.textContent = '/' + path;
                return levels[0];
            } catch {
                if (currentRequest !== request) return;
                folderError.textContent = 'Qovluğu açmaq mümkün olmadı.';
                folderError.hidden = false;
            } finally {
                if (currentRequest === request) tree.removeAttribute('aria-busy');
            }
        }

        back.addEventListener('click', () => showFolder(visits[position - 1], position - 1));
        forward.addEventListener('click', () => showFolder(visits[position + 1], position + 1));
        up.addEventListener('click', () => showFolder(parentOf(visits[position])));
        scanProjectButton.addEventListener('click', () => {
            if (activeFolderScan) {
                scanProjectButton.disabled = true;
                activeFolderScan.abort();
            } else {
                scanProject();
            }
        });
        document.getElementById('refresh-folder').addEventListener('click', async () => {
            invalidateFolderScan();
            const current = visits[position];
            const refresh = showFolder(current, position, true);
            const refreshRequest = request;
            if (await refresh || refreshRequest !== request || current === '') return;
            if (await showFolder('', null, true)) {
                folderError.textContent = 'Seçilmiş qovluq əlçatan deyil. İş qovluğuna qayıdıldı.';
                folderError.hidden = false;
            }
        });
        showFolder('').then(entries => {
            if (entries && folderScanStatus.textContent === '') scanProject(entries);
        });
    </script>
<?php elseif ($account === null): ?>
    <main>
        <h1>IDE Z32 quraşdırması</h1>
        <?php if (!$localRequest && !IDE_ENABLE_REMOTE_LOGIN): ?>
            <p>Uzaq giriş bağlıdır. Administrator onu HTTPS üzərindən aktiv edə bilər.</p>
        <?php else: ?>
            <p>Administrator IDE_BOOTSTRAP_USERNAME və IDE_BOOTSTRAP_PASSWORD_HASH ayarlarını doldurmalıdır. Quraşdırma addımları README faylındadır.</p>
        <?php endif; ?>
    </main>
<?php else: ?>
    <main>
        <h1>Giriş</h1>
        <p id="login-error" role="alert"<?= $error === '' ? ' hidden' : '' ?>><?= htmlspecialchars($error, ENT_QUOTES, 'UTF-8') ?></p>
        <?php if ($canResume): ?>
            <form class="reset-form" method="post" action="<?= $pageUrl ?>">
                <input type="hidden" name="csrf" value="<?= $csrf ?>">
                <button class="icon-button" type="submit" name="action" value="remember-login"><?= ideIcon('login') ?>Yadda saxlanmış girişlə davam et</button>
            </form>
        <?php endif; ?>
        <form id="login-form" method="post" action="<?= $pageUrl ?>" autocomplete="on">
            <input type="hidden" name="csrf" value="<?= $csrf ?>">
            <label>İstifadəçi adı
                <input name="username" autocomplete="username" value="<?= $canResume ? htmlspecialchars($account['username'], ENT_QUOTES, 'UTF-8') : '' ?>" maxlength="128" required>
            </label>
            <label>Şifrə
                <input type="password" name="password" autocomplete="current-password" maxlength="72" required>
            </label>
            <label class="remember-option">
                <input type="checkbox" name="remember" value="1">
                Məni xatırla
            </label>
            <input type="hidden" name="action" value="login">
            <button class="icon-button" type="submit"><?= ideIcon('login') ?>Daxil ol</button>
        </form>
    </main>
<?php endif; ?>
</body>
</html>
