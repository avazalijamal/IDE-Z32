# IDE Z32 — Serverdə qurulan PHP veb IDE

[English](README.md) · **Azərbaycanca** · [Русский](README.ru.md)

IDE Z32 öz serverinizdə quraşdırılan, brauzerdən işləyən və tək PHP faylında yayımlanan kod redaktorudur. Layihə fayllarını sintaksis rəngləndirməsi ilə redaktə etmək, statik HTML-i yerli CSS ilə önizləmək və ZIP arxivlərini yaratmaq və çıxarmaq olur. Tətbiq PHP-nin daxili sessiyalarından istifadə edir, verilənlər bazası və kənar kitabxana tələb etmir.

[Funksiyalar](#funksiyalar) · [User quraşdırması](#quraşdırma-və-yükləmə) · [Tez-tez verilən suallar](#tez-tez-verilən-suallar)

| Buraxılış | İstifadə sahəsi | Fayl və terminal sərhədi |
| --- | --- | --- |
| [User](#user-buraxılışı) | Son istifadəçilər, gündəlik redaktə və HTTPS hostinqi | Seçilmiş iş qovluğu, qorunan fayllara giriş məhdudiyyəti və daxili terminal əmrləri |
| [Developer](#developer-buraxılışı) | Tək operatorun şəbəkədən təcrid olunmuş sınaq VM-i | Disk kökünə qədər fayl naviqasiyası və PHP prosesinin icazələri ilə sistem əmrləri |

**Yayım üçün `user/ide.php` seçin.** `developer` nüsxəsinin cari kodunda doldurulmuş giriş və bərpa e-poçtu ayarları, həmçinin kuki şifrələmə açarı var. Bu faylı və həmin dəyərləri ehtiva edən Git tarixçəsini açıq repozitoriyaya və ya buraxılış arxivinə daxil etməzdən əvvəl məxfi məlumatları çıxarın və istifadə olunmuş giriş məlumatlarını yeniləyin.

## Funksiyalar

- **Kod redaktoru** sintaksis rəngləndirməsini və **Ctrl+S** ilə saxlamağı dəstəkləyir.
- **Fayl idarəetməsi** qovluq ağacı, arxa plan skanı, fayl yükləmə və endirmə, eləcə də ZIP əməliyyatlarını əhatə edir.
- **Statik HTML önizləməsi** yerli CSS, şrift və şəkilləri yükləyir. Dəstəklənən mətn və şəkil ünvanları önizləmədən redaktə olunur.
- **User terminalı** iş qovluğunda `pwd`, `cd`, `ls` və `cat` kimi daxili əmrləri işlədir.

## User buraxılışı

[PHP faylı](user/ide.php) · [Ətraflı quraşdırma](user/README.az.md) · [Yayımlama təlimatı PDF](user/output/pdf/ide-z32-yekun-hesabat.pdf)

### Quraşdırma və yükləmə

1. [`user/ide.php`](user/ide.php) faylını endirin və PHP işlədən saytın veb qovluğuna yerləşdirin. README və PDF quraşdırma sənədləridir.
2. Administrator hesabı üçün yeni istifadəçi adı və ən azı 15 simvolluq, ən çox 72 baytlıq şifrə seçin. [User təlimatındakı](user/README.az.md) əmrlə heş yaradın. Server nüsxəsində `IDE_BOOTSTRAP_USERNAME` və `IDE_BOOTSTRAP_PASSWORD_HASH` ayarlarını, yaxud eyni adlı mühit dəyişənlərini doldurun. Buraxılışda hazır hesab yoxdur.
3. `IDE_WORKSPACE_PATH` ayarına PHP-nin işləyə bildiyi mövcud layihə qovluğunun tam yolunu yazın. Fayl yaratmaq, saxlamaq, köçürmək və silmək üçün veb kökündən kənar yol seçin. Məsələn, tətbiq `/home/example/public_html/ide.php` ünvanındadırsa, iş qovluğu `/home/example/ide-projects` ola bilər.
4. Uzaqdan istifadə üçün `IDE_ENABLE_REMOTE_LOGIN` ayarını aktiv edin və səhifəni HTTPS ilə açın. PHP HTTPS bağlantısını tanımalı, sessiya və sistemin müvəqqəti saxlama qovluqlarına yaza bilməlidir.
5. Girişdən sonra zərərsiz sınaq faylı yaradın, saxlayın və yenidən açın. ZIP əməliyyatları üçün PHP-nin `Phar` dəstəyi lazımdır.

### İcazələr və risklər

- Terminal yalnız `pwd`, `cd`, `ls`, `cat` kimi daxili əmrləri işlədir. Arxa plan skanı layihə qovluğu ilə məhdudlaşır. Qorunan faylların adları siyahıda görünə bilər, məzmununa giriş isə ayrıca yoxlanılır.
- Canlı saytın fayllarını oxumaq üçün `IDE_ALLOW_PUBLIC_READ` ayrıca aktivləşdirilir. `IDE_ALLOW_PUBLIC_STATIC_EDIT` də aktiv olduqda uyğun mövcud HTML, CSS və JavaScript faylları yerində saxlanır. Veb kökündə PHP və server ayarlarına yazma, yeni fayl yaratma, yükləmə və silmə bağlı qalır.
- İş qovluğunda istifadəçi icazə verilmiş faylları dəyişə və silə bilir. Statik fayl canlı sayt tərəfindən istifadə olunursa, **Saxla** əməliyyatı həmin faylı birbaşa dəyişdirir. Yayımdan əvvəl vacib faylların ehtiyat nüsxəsini saxlayın.
- Hər quraşdırma bir hesabla işləyir. Bu hesab IDE-dəki iş qovluğuna verilən icazələrdən istifadə edir. Ayrı istifadəçi rolları və hesablar üçün ayrıca giriş idarəetməsi lazımdır.
- [E-poçtla bərpa](user/README.az.md#e-poçtla-şifrə-bərpası) yalnız lokal, faylda konfiqurasiya edilmiş hesab üçündür. Canlı hostinqdə giriş məlumatlarını administrator idarə edir.

## Developer buraxılışı

[PHP faylı](developer/ide.php) · [Əvvəlki təhlükəsizlik auditi PDF](developer/output/pdf/ide-tehlukesizlik-hesabati.pdf)

### Lokal quraşdırma

1. Ayrı sınaq VM-i hazırlayın və məhsul məlumatları əvəzinə sınaq layihəsinin nüsxəsini istifadə edin. VM-ə host disklərini, istehsal açarlarını və ortaq hesab məlumatlarını qoşmayın.
2. [`developer/ide.php`](developer/ide.php) faylını yalnız həmin VM-dəki PHP qovluğuna kopyalayın. Fayldakı `USERNAME` və `PASSWORD` ayarları tətbiq tərəfindən birbaşa oxunur. Sınaq üçün ayrıca giriş məlumatları seçin və başqa sistemdə işlənən şifrəni burada istifadə etməyin. Bərpa e-poçtundan istifadə etmirsinizsə, `PASSWORD_RESET_EMAIL` və `PASSWORD_RESET_FROM` dəyərlərini boş saxlayın.
3. PHP xidmətini yalnız VM-in `localhost` ünvanında və aşağı səlahiyyətli hesabla işlədin. VM-in öz brauzerindən `http://127.0.0.1:8000/ide.php` ünvanını açın. PHP-nin lokal sınaq serverindən istifadə edirsinizsə, proqram qovluğunda bu əmri işlədin:

   ~~~sh
   php -S 127.0.0.1:8000
   ~~~

4. Sınağı bitirdikdən sonra PHP xidmətini dayandırın. Bu buraxılışı ictimai hostinqə, port yönləndirməsinə və ya internetdən əlçatan tunelə qoşmayın.

### İcazələr və risklər

| Sahə | Risk |
| --- | --- |
| Sistem terminalı | Terminal PHP prosesinin icazələri ilə sistem əmrləri icra edir. Hesab ələ keçirilərsə, həmin prosesin çata bildiyi fayl və xidmətlər risk altındadır. |
| Fayl ağacı | IDE-nin yerləşdiyi qovluqdan disk kökünə qalxmaq olur. PHP-nin icazələri daxilində layihədənkənar faylları oxumaq, dəyişmək və silmək mümkündür. |
| Giriş və yadda saxlama | Şifrə mənbə faylında açıq mətn kimi saxlanır. Yadda qalan giriş şifrələnmiş kuki ilə işləyir və şifrə giriş səhifəsinə əvvəlcədən yazıla bilər. Mənbə və etibarlı kuki həssas məlumatdır. |
| E-poçtla bərpa | Konfiqurasiya aktivdirsə, bərpa axını giriş məlumatlarını dəyişdirə və yeni məlumatları məktubla göndərə bilər. Bu səbəbdən istehsal poçt ünvanı və ya şifrəsi ilə istifadə etməyin. |

Developer sənədindəki audit əvvəlki kod vəziyyətini təsvir edir. User buraxılışının hazırkı quraşdırma addımları üçün [User təlimatına](user/README.az.md) baxın.

## Tez-tez verilən suallar

### IDE Z32 paylaşılan PHP hostinqində işləyirmi?

Bəli, PHP sessiyaları işləyirsə və PHP müvəqqəti saxlama qovluğuna yaza, seçilmiş layihə qovluğuna daxil ola bilirsə. User buraxılışından istifadə edin və uzaq giriş üçün HTTPS-i aktiv edin. Lokal sınaqlar PHP 8.2 ilə aparılıb. [Quraşdırma təlimatı](user/README.az.md)

### Verilənlər bazası və ya Composer lazımdırmı?

Tətbiq tək `ide.php` faylı daxilində çalışır və PHP sessiyalarından istifadə edir. ZIP əməliyyatları üçün PHP-nin `Phar` dəstəyi tələb olunur.

### Canlı saytı brauzerdən redaktə edə bilərəmmi?

User buraxılışında veb qovluğuna aid hər iki seçim aktiv olduqda mövcud uyğun HTML, CSS və JavaScript fayllarını saxlamaq olur. PHP və server ayarları qorunur. Tam fayl idarəetməsi üçün veb kökündən kənar iş qovluğu seçin.

### Vizual redaktor PHP səhifələrini dəstəkləyirmi?

Vizual redaktə statik `.html` və `.htm` fayllarının mənbəsindəki mətnə və şəkil ünvanlarına tətbiq olunur. Yazıla bilən məxfi iş qovluğunda PHP fayllarını kod rejimində redaktə etmək olar.

### Hansı buraxılışı quraşdırmalıyam?

Gündəlik iş və HTTPS hostinqi üçün User buraxılışını seçin. Developer buraxılışı geniş fayl və terminal icazələrinin təcrid olunduğu lokal sınaq VM-i üçündür.
