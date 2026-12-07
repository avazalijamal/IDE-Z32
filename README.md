# IDE Z32 — Self-hosted PHP web IDE

**English** · [Azərbaycanca](README.az.md) · [Русский](README.ru.md)

IDE Z32 is a self-hosted, browser-based code editor distributed as a single PHP file. You can edit project files with syntax highlighting, preview static HTML with local CSS, and create or extract ZIP archives. It uses native PHP sessions and runs without a database or third-party libraries.

[Features](#features) · [Set up the User edition](#installation-and-deployment) · [FAQ](#frequently-asked-questions)

| Edition | Intended use | File and terminal access |
| --- | --- | --- |
| [User](#user-edition) | Day-to-day editing and HTTPS hosting | Selected workspace, protected files, and built-in terminal commands |
| [Developer](#developer-edition) | An isolated test VM operated by one person | Filesystem navigation up to the drive root and system commands running with the PHP process's permissions |

**Deploy `user/ide.php` for regular use.** The current Developer source contains configured login and recovery email settings and a cookie encryption key. Sanitize the source and any Git history containing those values before publishing them. Rotate any credentials that have already been used or shared.

## Features

- **Code editor** with syntax highlighting and **Ctrl+S** saving.
- **Project file manager** with a folder tree, background scan, uploads, downloads, and ZIP archive tools.
- **Static HTML preview** with local stylesheets, fonts, and images. Edit supported text and image references directly from the preview.
- **Workspace terminal** in the User edition with built-in commands such as `pwd`, `cd`, `ls`, and `cat`.

## User edition

[Application file](user/ide.php) · [Full setup guide](user/README.md) · [Deployment guide PDF in Azerbaijani](user/output/pdf/ide-z32-yekun-hesabat.pdf)

### Installation and deployment

1. Download [`user/ide.php`](user/ide.php) and place it in the web directory of a PHP-enabled site. Keep the README and PDF for setup reference.
2. Choose a new administrator username and a password of at least 15 characters and at most 72 bytes. Use the command in [Initial setup](user/README.md#initial-setup) to generate a password hash. Set `IDE_BOOTSTRAP_USERNAME` and `IDE_BOOTSTRAP_PASSWORD_HASH` in the server copy or provide both as environment variables. The release ships without a configured account.
3. Set `IDE_WORKSPACE_PATH` to the full path of an existing project directory PHP can access. Choose a directory outside the web root if users need to create, save, move, or delete files. For example, if the app is at `/home/example/public_html/ide.php`, use `/home/example/ide-projects` as the workspace.
4. For remote access, enable `IDE_ENABLE_REMOTE_LOGIN` and open the app over HTTPS. PHP must recognize the HTTPS connection and have write access to its session and system temporary directories.
5. Sign in, create a disposable file, save it, and reopen it to verify the setup. ZIP operations use PHP's `Phar` support.

### Permissions and risks

- The terminal runs built-in commands such as `pwd`, `cd`, `ls`, and `cat`. Background scanning stays within the workspace. Protected file names may appear in listings, while access to their contents is checked separately.
- Enable `IDE_ALLOW_PUBLIC_READ` to browse the live site's files. Enable `IDE_ALLOW_PUBLIC_STATIC_EDIT` as well to save supported existing HTML, CSS, and JavaScript files in place. PHP and server configuration changes, file creation, uploads, and deletion remain blocked in the web root.
- A user can modify and delete permitted files in a writable workspace. Saving a static file that the live site serves changes that file immediately. Back up important files before deploying changes.
- Each installation has one account with access to the configured workspace. Separate accounts and roles require additional access management.
- [Password recovery by email](user/README.md#password-recovery-by-email) applies to a local installation with credentials configured in the PHP file. On live hosting, the administrator manages credentials.

## Developer edition

[Application file](developer/ide.php) · [Historical security audit PDF in Azerbaijani](developer/output/pdf/ide-tehlukesizlik-hesabati.pdf)

### Local installation

1. Prepare an isolated test VM and use a copy of a test project. Keep host disks, production keys, and shared account credentials outside the VM.
2. Copy [`developer/ide.php`](developer/ide.php) to the PHP directory inside that VM. Choose dedicated test credentials for `USERNAME` and `PASSWORD`. If you do not use email recovery, leave `PASSWORD_RESET_EMAIL` and `PASSWORD_RESET_FROM` empty.
3. Run PHP as a low-privilege account and bind the service to the VM's loopback interface. Open `http://127.0.0.1:8000/ide.php` in the VM's browser. To use PHP's built-in test server, run this command from the application directory.

   ~~~sh
   php -S 127.0.0.1:8000
   ~~~

4. Stop the PHP service when testing is complete. Keep this edition off public hosting, forwarded ports, and internet-accessible tunnels.

### Permissions and risks

| Area | Risk |
| --- | --- |
| System terminal | Commands run with the permissions of the PHP process. A compromised account can affect the files and services that process can reach. |
| File tree | Navigation can reach the drive root. PHP permissions determine which files outside the project can be read, changed, or deleted. |
| Login and remember me | The source stores the password in plain text. The remember-me cookie is encrypted and can prefill the password on the login page. Treat the source and any valid cookie as sensitive. |
| Email recovery | If configured, recovery can change the login credentials and email the new details. Use test addresses and credentials. |

The security audit covers an earlier code snapshot. For current installation instructions for the User edition, see the [User guide](user/README.md).

## Frequently asked questions

### Can I run IDE Z32 on shared PHP hosting?

Yes, if PHP can use sessions, write to its temporary directory, and access the selected project folder. Use the User edition and enable HTTPS for remote access. PHP 8.2 was used for local testing. See [Initial setup](user/README.md#initial-setup).

### Does IDE Z32 need a database or Composer?

No. The application is a single `ide.php` file and uses native PHP sessions. ZIP operations require PHP's `Phar` support.

### Can I edit a live website from the browser?

The User edition can save supported existing HTML, CSS, and JavaScript files in the web root when both public workspace options are enabled. PHP scripts and server configuration files remain protected. Use a private workspace for full project file management.

### Does the visual editor support PHP pages?

Visual editing is available for static `.html` and `.htm` files. It works with text and image references in the HTML source. PHP files can be edited as source in a writable private workspace.

### Which edition should I install?

Install User for regular editing and HTTPS hosting. Developer is intended for local testing in an isolated VM, where its broader filesystem and terminal permissions can be contained.
