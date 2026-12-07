# IDE Z32 User Edition

**English** · [Azərbaycanca](README.az.md) · [Русский](README.ru.md)

[Back to the IDE Z32 project](../README.md)

IDE Z32 is a browser-based editor that runs from a single PHP file. Use it to manage project files, edit code, preview static HTML, and work with ZIP archives.

## Initial setup

1. **Generate a password hash.** Choose a strong password of at least 15 characters and at most 72 bytes. Run the command below, enter the password, and press Enter. The terminal may display the password as you type.

   **Linux and macOS**

   ~~~sh
   php -r 'echo password_hash(rtrim(fgets(STDIN), chr(13).chr(10)), PASSWORD_DEFAULT), PHP_EOL;'
   ~~~

   **Windows with XAMPP**

   ~~~powershell
   & 'C:\xampp\php\php.exe' -r 'echo password_hash(rtrim(fgets(STDIN), chr(13).chr(10)), PASSWORD_DEFAULT), PHP_EOL;'
   ~~~

2. **Configure the account.** At the top of your server copy, set `IDE_BOOTSTRAP_USERNAME` to the username and `IDE_BOOTSTRAP_PASSWORD_HASH` to the generated hash. You can also set both as server environment variables. If you set either environment variable, the application expects both values from the environment.
3. **Choose the workspace.** Set `IDE_WORKSPACE_PATH` to the absolute path of an existing project directory. The `IDE_WORKSPACE` environment variable takes precedence when set. With neither setting configured, local file browsing starts in the directory containing `ide.php`.
4. **Start the application.** Place `ide.php` on a server that runs PHP. For local use, open the IDE on `localhost`. To use a domain, set `IDE_ENABLE_REMOTE_LOGIN` to `true` and open the page over HTTPS. If you use a reverse proxy, PHP must recognize the connection as HTTPS.

The release ships with no preset username or password. Each installation supports one configured account. Publish a copy with blank configuration values in a public repository.

## Choosing a workspace

**For full file management**, choose an existing directory outside the web root. PHP needs read and write permissions for it. For example, if the application file is at `/home/example/public_html/ide.php`, create a separate project directory and set its path.

~~~php
const IDE_WORKSPACE_PATH = '/home/example/ide-projects';
~~~

An example path for Windows with XAMPP is `C:/xampp/ide-projects`.

**To browse an existing website**, select the exact web directory and enable read access.

~~~php
const IDE_WORKSPACE_PATH = '/home/example/public_html';
const IDE_ALLOW_PUBLIC_READ = true;
const IDE_ALLOW_PUBLIC_STATIC_EDIT = false;
~~~

To save changes to existing HTML, CSS, JavaScript, and other supported static text files in that directory, set `IDE_ALLOW_PUBLIC_STATIC_EDIT` to `true` as well. PHP needs write permission for the file and its directory. In the web root, edits to PHP and configuration files, new file creation, uploads, moves, and deletion are blocked. When you save a file the site serves, the change is written directly to that file.

The workspace cannot be a parent directory that contains the web root.

## Everyday use

- The file tree scans the selected project in the background and includes hidden entries. Access to the contents of protected files is blocked.
- For an HTML file, open **Önizləmə** (Preview), click text or an image, select **Tətbiq et** (Apply), then select **Saxla** (Save). Local CSS, images, and fonts load from the workspace. Page JavaScript and external resources can be enabled separately.
- Enter `help` in the terminal to see built-in commands such as `pwd`, `cd`, `ls`, `dir`, and `cat`. Commands are limited to the workspace.
- Creating and extracting ZIP archives uses PHP's `Phar` extension. Application limits apply to file size and count.

## Password recovery by email

For a **local installation** with credentials configured in `ide.php`, set the recipient using `PASSWORD_RESET_EMAIL` or `IDE_RESET_EMAIL`. Set the sender using `PASSWORD_RESET_FROM` or `IDE_RESET_FROM` if needed. PHP's `mail()` must work, and the PHP process must have write access to both `ide.php` and its directory.

Open `ide.php?rst=resetpassword`, verify the code sent by email, and choose a new password. Emails contain a recovery code or a change notification. If you manage credentials through environment variables, update them in the server configuration.

## Server checks

- Tested with PHP 8.2. Sign-in requires PHP sessions and a system temporary directory outside the web root that PHP can write to.
- If the setup message appears, check the username, password hash, remote login setting, and HTTPS.
- If the workspace does not appear, check the absolute path, PHP read permissions, and any directory restrictions imposed by your hosting provider.
- If a saved change does not appear on the site, reopen the file in the IDE and check the browser's **Network** panel to confirm the site loads that file. The browser, web server, or CDN may still serve cached content.

## Publishing to a public repository

Use the clean release package in a new repository. Earlier Git history may contain old account configuration. Rotate any previously shared passwords and keep the configured production copy out of the public repository.

The [release report](output/pdf/ide-z32-yekun-hesabat.pdf) contains additional setup and testing information. The PDF is in Azerbaijani.
