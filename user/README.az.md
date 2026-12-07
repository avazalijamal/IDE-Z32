# IDE Z32

[English](README.md) · **Azərbaycanca** · [Русский](README.ru.md)

[IDE Z32 layihəsinə qayıt](../README.az.md)

IDE Z32 tək PHP faylından işləyən brauzer əsaslı redaktordur. Layihə fayllarını idarə etmək, kodu redaktə etmək, statik HTML önizləməsinə baxmaq və ZIP arxivləri ilə işləmək üçün istifadə olunur.

## İlk quraşdırma

1. **Şifrə heşi yarat.** 15 simvoldan az və 72 baytdan çox olmayan güclü şifrə seç. Aşağıdakı əmri işə sal, şifrəni yaz və Enter bas. Terminalda yazdığın mətn görünə bilər.

   **Linux və macOS**

   ~~~sh
   php -r 'echo password_hash(rtrim(fgets(STDIN), chr(13).chr(10)), PASSWORD_DEFAULT), PHP_EOL;'
   ~~~

   **Windows və XAMPP**

   ~~~powershell
   & 'C:\xampp\php\php.exe' -r 'echo password_hash(rtrim(fgets(STDIN), chr(13).chr(10)), PASSWORD_DEFAULT), PHP_EOL;'
   ~~~

2. **Hesabı təyin et.** Serverdə istifadə edəcəyin nüsxənin əvvəlində `IDE_BOOTSTRAP_USERNAME` dəyərinə istifadəçi adını, `IDE_BOOTSTRAP_PASSWORD_HASH` dəyərinə yaradılan heşi yaz. Eyni adlı hər iki dəyəri serverin mühit dəyişənlərində də təyin edə bilərsən. Mühit dəyişənlərindən biri təyin ediləndə proqram hər iki giriş dəyərini mühitdən gözləyir.
3. **İş qovluğunu seç.** `IDE_WORKSPACE_PATH` dəyərinə mövcud layihə qovluğunun tam yolunu yaz. `IDE_WORKSPACE` mühit dəyişəni təyin edilibsə, onun dəyəri üstün tutulur. Ayar boşdursa, lokal fayl baxışı `ide.php` faylının qovluğundan başlayır.
4. **İşə sal.** `ide.php` faylını PHP işlədən serverə yerləşdir. Lokal istifadə üçün IDE-ni `localhost` üzərindən aç. Domen üzərindən istifadə üçün `IDE_ENABLE_REMOTE_LOGIN` dəyərini `true` et və səhifəni HTTPS ilə aç. Əks proksi istifadə olunursa, PHP serveri bağlantını HTTPS kimi tanımalıdır.

Yayımlanan nüsxədə hazır istifadəçi adı və şifrə yoxdur. Hər quraşdırmada bir hesab konfiqurasiya edilir. İctimai repozitoriyaya konfiqurasiyası boş olan nüsxəni əlavə et.

## İş qovluğunun seçilməsi

**Tam fayl idarəetməsi üçün** veb kökündən kənarda mövcud qovluq seç. PHP-nin həmin qovluqda oxuma və yazma icazəsi olmalıdır. Məsələn, `ide.php` faylı `/home/example/public_html/ide.php` ünvanındadırsa, layihə üçün ayrıca qovluq yarat:

~~~php
const IDE_WORKSPACE_PATH = '/home/example/ide-projects';
~~~

Windows və XAMPP üçün uyğun yol nümunəsi `C:/xampp/ide-projects`-dir.

**Mövcud veb layihəsinə baxmaq üçün** dəqiq veb qovluğunu seç və oxuma rejimini aktiv et:

~~~php
const IDE_WORKSPACE_PATH = '/home/example/public_html';
const IDE_ALLOW_PUBLIC_READ = true;
const IDE_ALLOW_PUBLIC_STATIC_EDIT = false;
~~~

Veb qovluğundakı mövcud HTML, CSS, JavaScript və dəstəklənən digər statik mətn fayllarını saxlamaq üçün `IDE_ALLOW_PUBLIC_STATIC_EDIT` dəyərini də `true` et. Faylın və onun qovluğunun yazma icazəsi tələb olunur. Veb qovluğunda PHP və konfiqurasiya fayllarına yazma, yeni fayl yaratma, upload, köçürmə və silmə bağlıdır. Sayta xidmət edən fayla yazılan dəyişiklik diskdə həmin fayla birbaşa tətbiq olunur.

İş sahəsinin kökü kimi veb qovluğunu daxilində saxlayan yuxarı qovluğu seçmək mümkün deyil.

## Gündəlik istifadə

- Fayl ağacı seçilmiş layihəni arxa planda skan edir. Gizli elementlər də görünür. Qorunan faylların məzmununa giriş bağlıdır.
- HTML faylında **Önizləmə** rejimini aç, mətnə və ya şəklə kliklə, **Tətbiq et**, sonra **Saxla** seç. Yerli CSS, şəkillər və şriftlər iş qovluğundan yüklənir. Səhifənin JavaScript kodu və xarici resurslar ayrıca aktivləşdirilir.
- Terminalda `help` yazaraq `pwd`, `cd`, `ls`, `dir`, `cat` və digər daxili əmrləri gör. Əmrlər iş qovluğu ilə məhdudlaşır.
- ZIP arxivləmə və çıxarma PHP-nin `Phar` modulundan istifadə edir. Fayl ölçüsü və sayı üçün tətbiq hədləri var.

## E-poçtla şifrə bərpası

Giriş məlumatları `ide.php`-də təyin edilmiş **lokal quraşdırmada** alıcı üçün `PASSWORD_RESET_EMAIL` və ya `IDE_RESET_EMAIL` dəyərini yaz. Lazım gələrsə, göndərən ünvanını `PASSWORD_RESET_FROM` və ya `IDE_RESET_FROM` ilə təyin et. PHP-nin `mail()` xidməti işləməli və PHP prosesi `ide.php` faylına, eləcə də onun qovluğuna yaza bilməlidir.

`ide.php?rst=resetpassword` ünvanında e-poçtla gələn kodu təsdiqlə və yeni şifrə seç. Məktubda bərpa kodu və ya dəyişiklik bildirişi göndərilir. Giriş məlumatlarını mühit dəyişənləri ilə idarə edirsənsə, onları server konfiqurasiyasında yenilə.

## Server yoxlamaları

- PHP 8.2 mühitində sınaqdan keçirilib. Giriş üçün PHP sessiyaları və veb kökündən kənarda PHP-nin yaza bildiyi sistemin müvəqqəti qovluğu tələb olunur.
- Quraşdırma mesajı görünürsə, istifadəçi adı və heş ayarlarını, uzaq giriş seçimini və HTTPS-i yoxla.
- İş qovluğu görünmürsə, tam yolu, PHP xidmətinin oxuma icazəsini və hostinqdəki qovluq məhdudiyyətlərini yoxla.
- Saxlanmış düzəliş saytda görünmürsə, IDE-də faylı yenidən aç və brauzerin **Network** panelində saytın həmin faylı yüklədiyini yoxla. Brauzer, veb server və CDN keşi köhnə məzmunu göstərə bilər.

## Açıq repozitoriyaya yayımlama

Təmiz buraxılış paketini yeni repozitoriyaya əlavə et. Əvvəlki Git tarixçəsində köhnə hesab konfiqurasiyası ola bilər. Əvvəllər paylaşılmış şifrələri dəyiş və canlı server üçün doldurduğun nüsxəni açıq repozitoriyaya yükləmə.

Quraşdırma və sınaqlarla bağlı əlavə məlumat [Yekun hesabat](output/pdf/ide-z32-yekun-hesabat.pdf) sənədindədir.
