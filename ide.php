<?php
const USERNAME = 'admin';
const PASSWORD = 'ide-local-2026';

session_start([
    'use_strict_mode' => 1,
    'cookie_httponly' => true,
    'cookie_samesite' => 'Lax',
]);

header('Cache-Control: no-store');
$error = '';
$_SESSION['csrf'] ??= bin2hex(random_bytes(32));

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $csrf = $_POST['csrf'] ?? '';
    if (!is_string($csrf) || !hash_equals($_SESSION['csrf'], $csrf)) {
        http_response_code(400);
        exit('Sorğu etibarsızdır. Səhifəni yeniləyin və yenidən cəhd edin.');
    }

    $action = $_POST['action'] ?? '';
    if ($action === 'logout') {
        $_SESSION = [];
        session_regenerate_id(true);
        header('Location: ide.php', true, 303);
        exit;
    }

    if ($action === 'login') {
        $username = $_POST['username'] ?? '';
        $password = $_POST['password'] ?? '';

        if (is_string($username) && is_string($password)
            && hash_equals(USERNAME, $username) && hash_equals(PASSWORD, $password)) {
            session_regenerate_id(true);
            $_SESSION['authenticated'] = true;
            $_SESSION['csrf'] = bin2hex(random_bytes(32));
            header('Location: ide.php', true, 303);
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
    if (!is_string($relative) || (!$create && $action !== 'rename' && $action !== 'delete')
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

    $sourceName = $create ? null : array_pop($parts);
    $parent = $parts === [] ? $root : realpath($prefix . implode(DIRECTORY_SEPARATOR, $parts));
    if ($parent === false || !is_dir($parent)
        || ($parent !== $root && strncmp($parent, $prefix, strlen($prefix)) !== 0)) {
        http_response_code(404);
        exit;
    }

    $base = rtrim($parent, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR;
    $source = $sourceName === null ? null : $base . $sourceName;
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
?>
<!doctype html>
<html lang="az">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title><?= $loggedIn ? 'IDE səhifəsi' : 'Giriş' ?></title>
    <style>
        body { margin: 0; background: #f4f5f7; color: #20242a; font: 1rem system-ui, sans-serif; }
        main { max-width: 24rem; margin: 10vh auto; padding: 1.5rem; background: white; border-radius: .5rem; }
        h1 { margin: 0 0 1rem; }
        label { display: block; margin-bottom: 1rem; }
        input { display: block; width: 100%; box-sizing: border-box; margin-top: .25rem; padding: .5rem; font: inherit; }
        button { padding: .5rem 1rem; font: inherit; cursor: pointer; }
        [role="alert"] { color: #a21b22; }
        .ide-shell { display: flex; flex-direction: column; height: 100vh; height: 100dvh; }
        .ide-header { flex: none; display: flex; justify-content: space-between; align-items: center; padding: .75rem 1rem; background: white; border-bottom: 1px solid #ddd; }
        .ide-header h1 { margin: 0; font-size: 1.125rem; }
        .ide-layout { flex: 1; min-height: 0; display: grid; grid-template-columns: clamp(8rem, 30vw, 18rem) minmax(0, 1fr); }
        .explorer { display: flex; flex-direction: column; min-width: 0; min-height: 0; background: white; border-right: 1px solid #ddd; }
        .explorer-header { padding: .75rem; }
        .explorer h2 { font-size: 1rem; margin: 0 0 .5rem; }
        .navigation { display: flex; flex-wrap: wrap; gap: .25rem; }
        .navigation button { padding: .25rem .5rem; }
        button:disabled { cursor: default; }
        #folder-path { margin: .2rem 0 0; color: #526077; overflow-wrap: anywhere; font-size: .875rem; }
        .tree, .tree ul { list-style: none; padding-left: .85rem; margin: 0; }
        .tree { flex: 1; min-height: 0; overflow: auto; padding: 0 .75rem .75rem; }
        .tree button, .tree span { display: block; padding: .25rem; overflow-wrap: anywhere; text-align: left; }
        .tree button { width: 100%; border: 0; background: transparent; }
        .tree button:hover, .tree [aria-current="location"] { background: #e8eef7; }
        .editor { display: flex; flex-direction: column; min-width: 0; min-height: 0; }
        .editor-toolbar { display: flex; flex: none; gap: .75rem; align-items: center; justify-content: space-between; padding: .75rem 1rem; background: white; border-bottom: 1px solid #ddd; }
        .editor-location { min-width: 0; }
        .editor-content { flex: 1; min-height: 0; overflow: auto; padding: 1rem; }
        #file-status { margin-top: 0; }
        #file-name { overflow-wrap: anywhere; }
        #file-editor { width: 100%; box-sizing: border-box; min-height: 65vh; padding: .75rem; font: 1rem monospace; }
        #file-preview img, #file-preview video { display: block; max-width: 100%; max-height: 75vh; }
        [hidden] { display: none !important; }
        .context-menu { position: fixed; z-index: 1; max-width: calc(100vw - 1rem); padding: .25rem; border: 1px solid #ddd; border-radius: .35rem; background: white; box-shadow: 0 .3rem 1rem #0002; }
        .context-menu button { display: block; width: 100%; border: 0; background: none; text-align: left; }
        .context-menu button:hover, .context-menu button:focus-visible { background: #e8eef7; }
        .context-menu [data-action="delete"] { color: #a21b22; }
    </style>
</head>
<body>
<?php if ($loggedIn): ?>
<div class="ide-shell">
    <header class="ide-header">
        <h1>IDE səhifəsi</h1>
        <form method="post" action="ide.php">
            <input type="hidden" name="csrf" value="<?= $csrf ?>">
            <button type="submit" name="action" value="logout">Çıxış et</button>
        </form>
    </header>
    <div class="ide-layout">
        <aside class="explorer" aria-labelledby="explorer-title">
          <div class="explorer-header">
            <h2 id="explorer-title">Fayllar və qovluqlar</h2>
            <div class="navigation">
                <button id="back" type="button" disabled>Geri</button>
                <button id="forward" type="button" disabled>İrəli</button>
                <button id="up" type="button" disabled>Üst qovluq</button>
            </div>
            <p id="folder-error" role="alert" hidden></p>
          </div>
            <ul id="file-tree" class="tree"></ul>
        </aside>
        <section class="editor" aria-label="Fayl redaktoru">
            <div class="editor-toolbar">
                <div class="editor-location">
                    <strong id="file-name" hidden></strong>
                    <p id="folder-path" aria-live="polite">/</p>
                </div>
                <button id="save-file" type="button" aria-keyshortcuts="Control+S Meta+S" title="Ctrl+S / ⌘S" hidden>Saxla</button>
            </div>
            <div class="editor-content">
                <p id="file-status" role="status" hidden></p>
                <textarea id="file-editor" aria-label="Faylın məzmunu" spellcheck="false" wrap="off" hidden></textarea>
                <div id="file-preview"></div>
            </div>
        </section>
    </div>
</div>
    <div id="context-menu" class="context-menu" role="group" aria-label="Fayl və qovluq əməliyyatları" hidden>
        <button type="button" data-action="create-file">Yeni fayl</button>
        <button type="button" data-action="create-folder">Yeni qovluq</button>
        <button type="button" data-action="rename">Adını dəyiş</button>
        <button type="button" data-action="delete">Sil</button>
    </div>
    <script>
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
        const filePreview = document.getElementById('file-preview');
        const saveFile = document.getElementById('save-file');
        const csrf = <?= json_encode($csrf) ?>;
        const contextMenu = document.getElementById('context-menu');
        let menuTarget;
        let managing = false;

        function showMenu(event, path, folder) {
            event.preventDefault();
            const anchor = event.currentTarget.getBoundingClientRect();
            menuTarget = { path, folder };
            for (const button of contextMenu.querySelectorAll('button')) {
                const create = button.dataset.action.startsWith('create-');
                button.hidden = create ? !folder : path === '';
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
            const action = event.target.dataset.action;
            if (!action || !menuTarget || managing) return;
            contextMenu.hidden = true;

            const { path, folder } = menuTarget;
            const oldName = path.split('/').pop();
            const create = action.startsWith('create-');
            let name = '';
            if (action === 'delete') {
                if (!window.confirm('“' + oldName + '” həmişəlik silinsin?')) return;
            } else {
                const prompt = action === 'rename' ? 'Yeni ad' : (action === 'create-folder' ? 'Qovluğun adı' : 'Faylın adı');
                name = window.prompt(prompt, action === 'rename' ? oldName : '');
                if (name === null || name === '' || action === 'rename' && name === oldName) return;
            }

            const affectsOpenFile = !create && activePath !== null && isWithin(activePath, path);
            if (affectsOpenFile && openedFile?.saving) {
                window.alert('Faylın saxlanması bitdikdən sonra yenidən cəhd edin.');
                return;
            }
            if (affectsOpenFile && action === 'delete' && openedFile && fileEditor.value !== openedFile.saved
                && !window.confirm('Bu faylda saxlanmamış dəyişikliklər də silinəcək. Davam edilsin?')) return;

            managing = true;
            try {
                const sendOperation = recursive => fetch('ide.php?manage=1', {
                    method: 'POST',
                    body: new URLSearchParams({ action, csrf, path, name, recursive })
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
                if (response.status === 401) return window.location.replace('ide.php');
                if (!response.ok) {
                    const details = await response.json().catch(() => ({}));
                    const message = response.status === 409 ? 'Bu adda fayl və ya qovluq artıq var.'
                        : response.status === 400 ? 'Fayl və ya qovluq adı etibarsızdır.'
                        : 'Əməliyyatı yerinə yetirmək mümkün olmadı.';
                    window.alert(details.error || message);
                    return;
                }

                const parent = parentOf(path);
                const renamed = parent ? parent + '/' + name : name;
                const current = visits[position];
                let next = current;
                if (folder && !create && isWithin(current, path)) {
                    next = action === 'rename' ? renamed + current.slice(path.length) : parent;
                }
                if (folder && action === 'rename') {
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
                if (affectsOpenFile && action === 'rename') {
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
        });

        function fileStatusText(message) {
            fileStatus.textContent = message;
            fileStatus.hidden = message === '';
        }

        function fileUrl(path) {
            return 'ide.php?file=' + encodeURIComponent(path);
        }

        let activePath = null;
        function showFileName(path) {
            activePath = path;
            fileName.textContent = path.split('/').pop();
            fileName.title = rootPath + path;
            fileName.hidden = false;
        }

        async function openFile(path, fromFileOperation = false) {
            if (openedFile?.saving || managing && !fromFileOperation) return;
            if (openedFile && fileEditor.value !== openedFile.saved
                && !window.confirm('Saxlanmamış dəyişikliklər var. Başqa fayl açılsın?')) return;

            const currentRequest = ++fileRequest;
            openedFile = null;
            showFileName(path);
            fileEditor.hidden = true;
            saveFile.hidden = true;
            filePreview.replaceChildren();
            fileStatusText('Fayl açılır…');
            try {
                const response = await fetch(fileUrl(path));
                if (response.status === 401) return window.location.replace('ide.php');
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
                    fileEditor.focus();
                    return;
                }

                const preview = document.createElement(file.type === 'image' ? 'img' : 'video');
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

        async function showFolder(path, historyPosition = null) {
            const currentRequest = ++request;
            const segments = path === '' ? [] : path.split('/');
            const branches = ['', ...segments.map((_, index) => segments.slice(0, index + 1).join('/'))];
            folderError.hidden = true;

            try {
                const levels = await Promise.all(branches.map(async branch => {
                    const response = await fetch('ide.php?folder=' + encodeURIComponent(branch));
                    if (response.status === 401) {
                        window.location.replace('ide.php');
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
                        label.textContent = (entry.folder ? (expanded ? '▾ ' : '▸ ') : '· ') + entry.name;
                        label.type = 'button';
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
    <main>
        <h1>Giriş</h1>
        <?php if ($error !== ''): ?>
            <p role="alert"><?= htmlspecialchars($error, ENT_QUOTES, 'UTF-8') ?></p>
        <?php endif; ?>
        <form method="post" action="ide.php">
            <input type="hidden" name="csrf" value="<?= $csrf ?>">
            <label>İstifadəçi adı
                <input name="username" autocomplete="username" required>
            </label>
            <label>Şifrə
                <input type="password" name="password" autocomplete="current-password" required>
            </label>
            <button type="submit" name="action" value="login">Daxil ol</button>
        </form>
    </main>
<?php endif; ?>
</body>
</html>
