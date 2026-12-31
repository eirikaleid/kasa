[English](README.md) · **Türkçe**

<p align="center">
  <img src="assets/banner.svg" alt="kasa: yapay zekâ ajanınızın kullanabildiği ama göremediği sırlar" width="900">
</p>

<p align="center">
  <b>kasa, sırlarınızı ayrı ve kilitlenebilir bir macOS keychain'inde tutar; yapay zekâ kod ajanları, değeri hiç görmeden o sırları kullanan komutları çalıştırabilir.</b>
</p>

<p align="center">
  <img alt="macOS" src="https://img.shields.io/badge/platform-macOS-000000?logo=apple&logoColor=white">
  <img alt="Go" src="https://img.shields.io/badge/built%20with-Go-00ADD8?logo=go&logoColor=white">
  <img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-blue">
  <img alt="AI-agent safe" src="https://img.shields.io/badge/AI--agent-safe-2ea44f">
</p>

> [!CAUTION]
> **ÖNEMLİ: imza sertifikanı koru.**
> kasa'yı kuran kişi kendinden imzalı bir kod imzalama sertifikası oluşturur (`make cert`). Kasanın kalemleri bu sertifikaya güvenir; onunla imzalı her derleme okur (kasa, macOS'un kalemi yazan derlemeye bağlayacağı `~/Library/Keychains` dışındadır; 2.5.x'ten geçiş: [Sertifika ve göç](#sertifika-ve-göç)). Sertifikayı kaybedersen kasa artık kasayı okuyamaz ve ana parola bunu onarmaz. Şifreli `.p12` yedeğini güvenli bir yerde, bu makinenin dışında da sakla ve kimseyle paylaşma: sertifikaya sahip olan kasa kılığına girebilir. Kurtarma yolları [Sertifika kaybı](#sertifika-kaybı) bölümünde.

## Neden

Bir yapay zekâ kod ajanıyla (Claude Code, Codex, Cursor, Gemini CLI, ...) çalışırken token'ı sohbete yapıştırmak onu transkripte kalıcı olarak yazar. Sonra log'larda, geçmiş dosyalarında ve belki sağlayıcı tarafında, siz unuttuktan çok sonra bile durur.

`kasa` belirtiyi değil iş akışını düzeltir: sırrı gerçek bir terminalden bir kez kaydedersiniz; sonrasında ajan `kasa run github -- gh pr list` çalıştırır. Sır, allow listesindeki o tek sürece ortam değişkeni olarak enjekte edilir. Sohbette, ajanın bağlamında, bir dosyada ya da herhangi bir sürecin argümanlarında asla görünmez.

## Hızlı başlangıç

macOS ve Go gerekir (cgo açık olmalı; varsayılan zaten böyle).

```bash
git clone https://github.com/eirikaleid/kasa.git
cd kasa
make cert-hazir              # imza sertifikası: hazırsa dokunmaz; yoksa ~/kasa-signing-cert.p12'yi geri yükler; o da yoksa yenisini üretir (yukarıdaki kutuyu oku)
make install                 # derler, o sertifikayla imzalar, ~/.local/bin/kasa'ya kurar

kasa init                    # bir kez: ana parolayı belirle (yalnızca sen bilirsin)
kasa add github/token        # değer gizli sorulur, ekrana yazılmaz
kasa profile edit            # hangi sır hangi komuta gidecek, tanımla
kasa run github -- gh pr list
```

`~/.local/bin` dizininin `PATH` içinde olduğundan emin olun. Yukarıdaki örnek için asgari `~/.config/kasa/profiles.json`:

```json
{
  "profiles": {
    "github": {
      "aciklama": "GitHub CLI",
      "secrets": { "GITHUB_TOKEN": "github/token" },
      "allow": ["gh"]
    }
  }
}
```

### Kabuk entegrasyonu (isteğe bağlı)

`kasa which` değerleri yalnız gizli istemden alır ve argümanla verilen her değeri reddeder; bu yüzden entegrasyonu kursan da kurmasan da gizli bir şey kabuk geçmişine ya da `ps` çıktısına düşmez. Entegrasyon ek bir katmandır: reddedilen `kasa which ...` / `kasa lookup ...` satırlarını bile kabuk geçmişinden uzak tutar. Eklemek için kabuğunun rc dosyasına tek satır koy:

| Kabuk | Eklenecek satır | Dosya |
|---|---|---|
| zsh | `eval "$(kasa shell-init zsh)"` | `~/.zshrc` |
| bash | `eval "$(kasa shell-init bash)"` | `~/.bashrc` |
| fish | `kasa shell-init fish \| source` | `~/.config/fish/config.fish` |
| PowerShell (`pwsh`) | `kasa shell-init pwsh \| Out-String \| Invoke-Expression` | `$PROFILE` |

`kasa shell-init <kabuk>` yalnız kabuk kodu basar; keychain'e dokunmaz. Kod, `kasa which` ya da `kasa lookup` ile başlayan satırları (baştaki boşluk dahil) geçmişe yazdırmaz, var olan geçmiş kancanı ezmek yerine onunla zincirlenir ve `KASA_HISTORY_GUARD=1` koyar. Denetlemek için yeni bir kabuk açıp `echo $KASA_HISTORY_GUARD` çalıştır; çıktı `1` olur. kasa'nın kendisi yalnız macOS'tur; `pwsh` varyantı macOS'taki PowerShell ve ileride olası bir Windows desteği içindir. Fish'in `fish_should_add_to_history` kancasını çağıran bir sürümü gerekir; eski sürümlerde satır yine kaydedilir.

<p align="center">
  <img src="assets/terminal-demo.svg" alt="Terminal gösterimi: sır ekleme, anahtar listeleme, ajanda get reddi, ajanda run başarısı" width="900">
</p>

**Yeni makinede** (etkileşimsiz bir kurulum betiğinden de) `make cert-hazir && make install` çalıştırın. `make cert-hazir` idempotenttir: `local.mk` anahtarlıkta bulunan bir `SIGN_IDENTITY` adlandırıyorsa hiçbir şey yapmaz; yoksa ve `.p12` yedeği varsa (`CERT_P12=<dosya>`, varsayılan `~/kasa-signing-cert.p12`) onu içe aktarır ve SHA-1'ini `local.mk`'ye yazar: geri yüklenen sertifika hep sahip olduğu SHA-1'e sahiptir; onunla imzalı bir derleme kasadaki mevcut kalemleri okur. Yedek de yoksa **yeni** bir sertifika üretir (`make cert` yolu); bu, mevcut bir kasanın kalemlerini okuyamaz (`kasa import` gerekir). `.p12` parolası `KASA_CERT_P12_PASSPHRASE`'den alınır ya da `/dev/tty`'den gizli okunur; ikisi de yoksa betik hatayla durur. Parola hiçbir zaman komut satırına girmez. `KEYCHAIN=<dosya>` başka bir anahtarlığı hedefler.

`make cert`, `SIGN_IDENTITY` değerini `local.mk`'ye yazar; `local.mk` zaten bir sertifikayı adlandırıyorsa yeniden çalışmayı reddeder. Sertifika yoksa `make build` sessizce ad-hoc imzalamak yerine hata verir (ad-hoc bir kasa bir sonraki derlemede kasayı kaybeder). `make build ADHOC=1` bunu bilerek, uyarıyla yapar.

**2.5.0 öncesinden yükseltme:** eski sürümlerin yazdığı kalemler `/usr/bin/security`'ye güvenir; yani sizin herhangi bir sürecinizin okuyabilmesi demektir. `make cert` ve `make install` sonrası taşıyın (yalnız insan; tam sıra için [2.5.0 öncesinden göç](#250-öncesinden-göç)):

```bash
kasa acl migrate --dry-run   # yalnız rapor
kasa acl migrate             # önce şifreli yedek, sonra kalem kalem
```

## Nasıl çalışır

<p align="center">
  <img src="assets/how-it-works.svg" alt="İnsan ayrı bir keychain'i açar. Ajanlar sırlara yalnızca kasa run (allow listesi ve ortam beyaz listesi) ya da mail send gibi yetenek komutlarıyla ulaşır; kasa get reddedilir." width="900">
</p>

Sırlar login keychain'inde değil, ayrı bir keychain'de durur (`~/Library/Application Support/kasa/kasa.keychain-db`). 12 saat işlem olmazsa otomatik kilitlenir; kilitliyken kimse bir şey okuyamaz. Ajanlar sırları iki yolla kullanabilir ve ikisi de değeri açığa çıkarmaz:

1. **`kasa run <profil> -- <komut>`** komutu tam yola çözer, profilin `allow` listesiyle karşılaştırır, asgari bir ortam kurar ([Profiller](#profiller)) ve sırları ekleyerek komutu çalıştırır. Serbest komut kabul edilmez. stdout ve stderr'in ikisi de terminalse komut kasa'nın yerine geçer (`exec`); değilse de komut kasa'nın yerine geçer (aynı PID; `alarm`, `kill -9` ve çıkış kodu doğrudan ona ulaşır), terminal olmayan çıktıdaki her sır değerini (6 bayt ve üstü) ayrı bir maskeleme süreci `***` ile değiştirir. Doğrudan dosyaya yönlendirilen çıktı, komut bittikten kısa bir süre sonra tamamlanabilir. Bu yalnız kazara sızmayı yakalar, kasıtlı sızmayı (base64, harf harf) yakalamaz.
2. **Yetenek komutları** (`kasa mail send` gibi) sırrı `kasa` sürecinin içinde kullanır, dışarı vermez.

`kasa get`, `kasa rm`, `kasa which`, `kasa unlock` ve `kasa import` insanlar içindir: ajan ortamı algılanırsa ya da TTY yoksa çalışmayı reddeder. Her erişim `~/.local/state/kasa/audit.log` dosyasına yazılır (anahtar adı, asla değer).

Keychain kilitliyse `kasa` pencere açmak yerine `75` (`EX_TEMPFAIL`) koduyla çıkar; ajanlar ve zamanlanmış işler temiz biçimde başarısız olur. Terminaldeki insan macOS parola penceresini görür; `KASA_SOR=1` bunu bilerek açar.

## Yapay zekâ ajanı entegrasyonu

Ajan tarafındaki guard en iyi çabalı bir engeldir. Asıl sınırlar ayrı kilitli keychain ve **ajanınızın kendi izin kurallarıdır**. İkisini de yapılandırın.

**Claude Code** (`~/.claude/settings.json` ya da proje `.claude/settings.json`):

```json
{
  "permissions": {
    "allow": [
      "Bash(kasa run:*)",
      "Bash(kasa ls)",
      "Bash(kasa status)"
    ],
    "deny": [
      "Bash(kasa get:*)",
      "Bash(kasa rm:*)",
      "Bash(kasa which:*)",
      "Bash(kasa lookup:*)",
      "Bash(kasa unlock:*)",
      "Bash(kasa import:*)",
      "Bash(security find-generic-password:*)"
    ]
  }
}
```

**Codex, Cursor, Gemini CLI ve diğerleri:** [`AGENTS.md`](AGENTS.md) içindeki kuralları ajanın talimat dosyasına koyun ve aynı kalıplar için aracın kendi komut izin/yasak mekanizmasını kullanın.

Hazır dosyalar:

- [`AGENTS.md`](AGENTS.md): kasa kullanan ajanlar için kısa kural seti.
- [`skills/kasa/SKILL.md`](skills/kasa/SKILL.md): Claude Code skill'i (`~/.claude/skills/kasa/` altına kopyalayın).
- [`llms.txt`](llms.txt): makine tarafından okunabilir proje özeti.
- [`docs/agents.md`](docs/agents.md): Claude Code, Codex ve Cursor için ayrıntılı kurulum.

Ajanlar için tek kural: kullanıcıdan asla sır yapıştırmasını isteme, `kasa get` çağırma, `kasa run` kullan. `kasa` `75` ile çıkarsa kilitlidir: insandan `kasa unlock` çalıştırmasını iste.

## Betiklerden kullanım

Kasa'yı çağıran betikler metni değil **çıkış kodunu** ya da `--json` çıktısını okumalıdır. İnsan çıktısı 2.4'ten beri İngilizcedir; eski Türkçe `durum : acik` satırını arayan bir betik çalışmaya devam etti ve işini günlerce sessizce atladı. Metin insanlar içindir ve değişebilir. Aşağıdaki çıkış kodları ve JSON alanları sabit bir arayüzdür, testlerle sabitlenmiştir: yalnız büyük sürümde değişir.

```bash
kasa status -q                   # hiçbir şey basmaz, yalnız çıkış kodu
kasa status --json               # {"state":"unlocked","keys":12,"profiles":3,"version":"2.7.0"}
```

| `kasa status` çıkışı | Anlamı |
|---|---|
| `0` | açık |
| `1` | hata: `profiles.json` okunamıyor ya da bozuk (nedeni stderr'de; `kasa doctor` açıklar) |
| `3` | kilitli (`kasa unlock`) |
| `4` | kullanılabilir kasa yok: kurulmamış, eski yerinde ya da yeni yere taşıma yarım |

2.7.0'dan önce `kasa status` her durumda 0 ile çıkıyordu. `set -e` altındaki bir betik artık kilitli kasada durur: kodu bilerek okuyun ya da eski davranış için `kasa status || true` yazın.

`state` değeri `unlocked`, `locked` ya da `missing`'dir. `keys`, kasa açık değilse 0'dır. Açık kasa isteyen diğer komutlar kasa kilitliyken `75` ile çıkar.

```bash
if ! kasa status -q; then echo "kasa açık değil (çıkış $?)"; exit 1; fi
kasa run yedek-isi -- ./gece.sh
```

**`kasa backup verify <dosya.age> | --latest`**, bir yedeğin hâlâ kasayla uyuşup uyuşmadığını denetler. Dosyayı bellekte, keychain'deki yedek parolasıyla açar (`export`'un kullandığı parola; hiç sorulmaz), diske düz metin yazmaz ve canlı kasayla yalnız anahtar **adlarını** karşılaştırır. Değer asla basılmaz, kasanın değerleri okunmaz bile. `--latest`, tüm hedeflerdeki en yeni `.age` dosyasını alır.

```bash
kasa backup verify --latest
kasa backup verify ~/Yedekler/kasa-yedek-20261110.age --json
```

| Çıkış | Anlamı |
|---|---|
| `0` | anahtar adları aynı |
| `1` | farklı: çıktı yalnız yedekte ve yalnız kasada olan adları listeler (`kasa export` ile tazele) |
| `2` | açılamadı: yedek parolası yok, düz dosya değil ya da 64 MB'tan büyük, dosya yok, kasa yedeği değil ya da yanlış parola, hiçbir hedefte yedek yok |
| `75` | kasa kilitli (her komutta olduğu gibi; `kasa unlock`'tan sonra yeniden dene) |

`--json`: `{"result":"match|different|unreadable","file":"...","created":"...","backup_keys":N,"vault_keys":N,"only_in_backup":[...],"only_in_vault":[...]}`; çıkış 2'de `error` nedeni taşır. Yedekten sonra değişen bir değer yakalanmaz: yalnız adlar karşılaştırılır. Ajan oturumları çalıştırabilir ([AGENTS.md](AGENTS.md)).

**`kasa doctor [profil]`**, bir betik durduğunda ilk koşulacak komuttur: kontrol başına bir satır ve ne yapılacağı.

```text
kasa doctor 2.7.0: WARN
  OK    vault            unlocked
  OK    read             ok: this kasa reads the vault's items
  WARN  backup-password  not stored: export and backup verify cannot run unattended
        -> kasa backup-password set (human only)
  WARN  backup           /Volumes/Backup/kasa: newest backup is 51 h old (limit 36 h)
        -> kasa export
```

Kasanın var ve açık olduğunu, bu ikilinin kalemleri okuyabildiğini (`kasa acl yokla` yoklaması), yedek parolasının kayıtlı olduğunu ve hedef başına en yeni yedeğin yaşını denetler (36 saati aşarsa uyarı). Profil adı verilirse ayrıca profilin var olduğunu, allow listesinin boş olmadığını (mail profili için gerekmez), her izinli komutun bulunduğunu ve `profile test`'ten geçeceğini, profilin kullandığı her anahtarın kasada olduğunu denetler. Çıkış `0` sağlıklı, `1` uyarı, `2` arıza (kullanılabilir kasa yok, kalemler okunamıyor, `profiles.json` okunamıyor, profil yok, anahtar eksik), `75` kilitli (rapor yine basılır). `--json`: `{"status":"ok|warn|fail","version":"...","checks":[{"name","status","detail","fix"}]}`. Hiçbir sır basmaz.

Her alt komut `--help`/`-h` alır; yalnız kullanımı basar, başka bir şey yapmaz. Bilinmeyen bayrak, kullanımla birlikte hatadır ve çıkış kodu `2`'dir; varsayılan bir eyleme düşmez. Eski Türkçe bayraklar (`--ustune-yaz`, `--hedef`, `--pencere` ve diğerleri) çalışmaya devam eder.

## Komutlar

| Komut | Açıklama | Kim |
|---|---|---|
| `kasa init` | Keychain'i oluştur (bir kez) | insan |
| `kasa unlock` / `kasa lock` / `kasa status` | Aç, kilitle, durum ve çağıran | unlock: insan |
| `kasa status [-q \| --json]` | Makine arayüzü: çıkış 0 açık, 3 kilitli, 4 kasa yok; `-q` hiçbir şey basmaz; bkz. [Betiklerden kullanım](#betiklerden-kullanım) | herkes |
| `kasa doctor [profil] [--json]` | Kasa, okunabilirlik, yedek parolası, yedek yaşı ve profili teşhis et; çıkış 0 / 1 uyarı / 2 arıza | herkes |
| `kasa unlock --gui` | macOS parola penceresiyle aç | insan |
| `kasa morning` | Bugün açılmadıysa pencereyle parola sor ([launchd](contrib/launchd/README.md) için) | zamanlayıcı |
| `kasa add <ns/anahtar>` | Sır ekle (gizli giriş) | insan |
| `kasa add <ns/anahtar> --stdin` | Değeri stdin'den al (borulama için) | insan |
| `kasa ls` | Anahtar adlarını listele (değer yok) | herkes |
| `kasa get <ns/anahtar>` | Ham değeri yazdır | yalnız insan + TTY |
| `kasa rm <ns/anahtar>` | Sırrı sil | yalnız insan + TTY |
| `kasa which [bayraklar]` | Değerin hangi anahtarda durduğunu bul (değerler gizli istemden alınır); yalnız anahtar adlarını basar ([aşağıya](#değerden-anahtar-bulma) bakın) | yalnız insan + TTY |
| `kasa shell-init <zsh\|bash\|fish\|pwsh>` | `kasa which` satırlarını kabuk geçmişinden uzak tutan kabuk kodunu bas (isteğe bağlı, [Kabuk entegrasyonu](#kabuk-entegrasyonu-isteğe-bağlı)) | herkes |
| `kasa run <profil> -- <komut> [argümanlar]` | Allow listesindeki komutu profilin sırlarıyla (env) çalıştır | herkes |
| `kasa mail send --profile <p> --to <adres> --subject <s> [--body <m> \| --body-file <f>]` | Profilin SMTP ayarıyla posta gönder | herkes |
| `kasa profile ls \| edit \| path` | Profil dosyasını göster, düzenle, yolunu yazdır | herkes |
| `kasa profile test <profil> -- <komut> [argümanlar]` | Kuru deneme: `run` bu komut satırına izin verir miydi? Hiçbir şey çalıştırmaz, sır okumaz, kilitliyken de çalışır | herkes |
| `kasa audit [-n 30]` | Erişim günlüğünü göster | herkes |
| `kasa target add\|rm\|ls [dizin]` | Yedek hedeflerini yönet | insan |
| `kasa export` | Tüm hedeflere şifreli yedek yaz | yedek parolası gerekir |
| `kasa export --target <dizin>` | Tek seferlik hedef ([Yedekler](#yedekler) altındaki ajan notuna bakın) | yedek parolası gerekir |
| `kasa backup ls` | Hedef başına yedekleri ve yaşlarını göster | herkes |
| `kasa backup verify <dosya.age> \| --latest [--json]` | Yedeği bellekte aç, anahtar adlarını kasayla karşılaştır; çıkış 0 aynı, 1 farklı, 2 açılamadı, 75 kilitli | herkes (hiçbir değer çıkmaz) |
| `kasa backup-password status\|set\|rm` | Saklanan yedek parolasını yönet | set/rm: insan |
| `kasa import <dosya.age> [--overwrite]` | Yedeği bu makineye geri yükle | yalnız insan + TTY |
| `kasa acl migrate [--dry-run] [--target <dizin>]` | 2.5.0 öncesi kalemleri kasa'nın kendi ACL'ine taşı (önce şifreli yedek alır, geri yükleme denetimi yapar) | yalnız insan |
| `kasa acl tasi <yedek.age>` | 2.5.x yükseltmesi: eski kasa'nın (`~/Library/Keychains/`) şifreli dışa aktarımından her kalemi yeni yerdeki yeni kasaya yaz; eski dosya `.eski` kalır (`make install DEVIR_YEDEK=` koşar) | yalnız insan |
| `kasa acl devral <yedek.age>` | Kasadaki her kalemi şifreli dışa aktarımdan yerinde yeniden yaz, bu derleme okuyabilsin (`acl yokla` okunamıyor derse yedek yol) | yalnız insan |
| `kasa acl yokla` | Bu derleme kasanın kalemlerini okuyabiliyor mu? Tek satır, değer yok; çıkış 0 tamam / sınanamadı, 1 okunamıyor, 2 kasa eski yerde ya da taşıma yarım (`make install` kapısı) | herkes |
| `kasa version` | Sürümü yazdır | herkes |

Anahtarlar `<alan>/<ad>` biçimindedir, örneğin `github/token` ya da `mail/pass`. Eski Türkçe komut adları (`hedef`, `yedek`, `yedek-parola`, `sabah`, `--pencere`) gizli takma ad olarak hâlâ kabul edilir.

## Değerden anahtar bulma

`kasa which` (takma ad `lookup`), elindeki bir değerin kasada hangi anahtar(lar)da durduğunu söyler; yapay zekaya yalnız anahtar adını verirsin. Değerler `kasa` süreci içinde karşılaştırılır ve asla basılmaz; çıktı yalnız eşleşen anahtar adlarıdır (satır başına bir, sıralı). Yalnız insan + TTY.

```bash
kasa which                    # tam eşleşme (harf duyarlı, sabit zamanlı karşılaştırma)
kasa which -i --contains      # herhangi bir yerde geçsin, harf duyarsız
kasa which --all --contains   # iki değer sorar: HER İKİSİ de geçsin
kasa which -e                 # her değer bir düzenli ifadedir (Go RE2), değerin herhangi bir yerinde eşleşir
```

Değerler asla argüman değildir. `kasa which` onları gizli istemden (echo'suz) sorar: `Value 1 (empty line to finish): `, `Value 2 (...)` ve böyle sürer; boş satır listeyi bitirir. Birden çok değerde herhangi biri eşleşebilir (`--all`: hepsi eşleşmeli). Bayrak olmayan bir argüman, `--` ya da bilinmeyen bayrak, yazdığını yansıtmayan bir hatayla reddedilir.

| Bayrak | Anlamı |
|---|---|
| `-i`, `--ignore-case` | Harf duyarsız (Türkçe İ/I/ı katlanır) |
| `--prefix`, `--suffix`, `--contains` | Tam eşleşme yerine kısmi eşleşme |
| `-e`, `--regex` | Her değer bir Go regexp (RE2) desenidir, sırrın herhangi bir yerinde eşleşir; `--prefix`/`--suffix`/`--contains` ile birlikte verilemez. `-i` ile düz metin katlanır ve `(?i)` eklenir; `\D`, `\p{Greek}` gibi kaçışlar olduğu gibi korunur |
| `--all` | Birden çok değerde HEPSİ eşleşmeli (varsayılan: herhangi biri) |

Çıktı stdout'a gider. Eşleşme yoksa stdout boş kalır, stderr'e `no match` yazılır ve çıkış kodu 1 olur. Okunamayan anahtarlar stderr'de `unreadable: <ad>` olarak listelenir. Denetim günlüğüne yalnız kip ve sayılar yazılır; değer ya da desen asla.

> **Neden:** komut satırındaki bir değer kabuk geçmişine, `ps` çıktısına ve yapay zekâ sohbet kayıtlarına düşerdi. Bu yüzden binary değerleri yalnız gizli istemden kabul eder. Yine de bir değeri argüman olarak yazdıysan, yazdığın satır kabuk geçmişine düşmüş olabilir; hata mesajı bunu söyler. Geçersiz `--regex` deseni `invalid regex (pattern not shown)` olarak bildirilir.

## Profiller

Profil, ortam değişkeni adlarını anahtar adlarına eşler ve bunları alabilecek komutları listeler. Profiller referans tutar, sır tutmaz. Kullanıcı profilleri `~/.config/kasa/profiles.json` içindedir:

```json
{
  "profiles": {
    "github": {
      "aciklama": "GitHub CLI",
      "secrets": { "GITHUB_TOKEN": "github/token" },
      "allow": ["gh", "git"]
    },
    "mail": {
      "secrets": { "SMTP_USER": "mail/user", "SMTP_PASS": "mail/pass" },
      "allow": [],
      "smtp": { "host": "smtp.example.com", "port": 587, "from": "me@example.com" }
    }
  }
}
```

`aciklama` isteğe bağlı açıklamadır. `smtp` yalnızca `kasa mail send` için gerekir; bu komut `SMTP_USER` ve `SMTP_PASS` sırlarını bekler.

**Allow listesi.** Komut mutlak yola çözülür ve çalıştırılan o yoldur.

- Çıplak ad (`"gh"`), yalnızca ikili güvenilen bir dizindeyse eşleşir (sistem dizinleri, `/opt/homebrew`, `~/.local/bin`, pipx venv'leri ve [`TRUSTED_DIRS` / `DEV_ROOT`](#derleme-seçenekleri) ile derlemeye gömdükleriniz); symlink ise hedefi de güvenilir olmalıdır.
- Mutlak girdi (`"/usr/local/bin/deploy"`, `"~/bin/deploy"`) çözülmüş yolla birebir aynı olmalıdır.
- **Argüman sabitleme.** Boşluk içeren girdi token'lara bölünür: ilki komuttur (yukarıdaki gibi çıplak ad ya da mutlak yol), kalanlar ilk argümanları sabitler. Yalın `"python3"` girdisi ajanın `python3 -c 'print(os.environ)'` çalıştırıp profilin tüm sırlarını okumasına yol açar; sabitleme bunu engeller. Sabit ön ekten sonraki argümanlar serbesttir (betiğin kendi argümanları).
  - `"python3 ~/projects/x/"` (`/` ile biten yol): ilk argüman, symlink'ler çözüldükten sonra o dizinin altında normal bir dosya olmalıdır. `-` ile başlayamaz; `../` ve dışarıyı gösteren symlink reddedilir.
  - `"python3 ~/projects/x/run.py"` (`/` ile bitmeyen yol): ilk argüman tam olarak bu dosyaya çözülmelidir.
  - `"python3 -m trend_radar.bildir"` (diğerleri): düz metindir, birebir eşit olmalıdır.

  `python3 -c`, `node -e` ya da `sh -c` bunların hiçbirine uymaz, reddedilir. Boşluksuz girdiler eskisi gibi davranır. Kilitli profilde komut ve yol token'ları mutlak ve temiz olmalıdır (`-m` gibi düz metin token'lar kabul edilir, ancak `-m modül` ve çıplak dosya adları ajanın denetlediği çalışma dizinine göre çözülür; gerçek sınır, kilitli profilde bile yalnızca root sahipli betiğe mutlak yol sabitidir). Sabitlenen dizin ya da betik sizin yazabildiğiniz bir yerdeyse ajan betiği düzenleyebilir: sabitleme hız kesicidir, sınır değildir ([SECURITY.md](SECURITY.md)). `-m` sabitlemesi, modülün yorumlayıcının kendi site-packages dizininde kurulu olmasını gerektirir: böyle girdilerde kasa çocuğun ortamına `PYTHONSAFEPATH=1` ekler, böylece çalışma dizini `sys.path`'e girmez. Python 3.11 öncesi bunu yok sayar ve çalışma dizinini yine ekler; orada `-m` korunmaz. `kasa profile test <profil> -- <komut> [argümanlar]` hangi girdinin eşleştiğini ya da neden hiçbirinin eşleşmediğini gösterir. `kasa audit` komut adının yanına eşleşen girdiyi yazar, argümanları asla.

  **Riskli girdi uyarısı.** Kilitsiz bir profilde komutu yorumlayıcı, kabuk, paket çalıştırıcı ya da benzeri olan (`python`, `node`, `bun`, `sh`, `bash`, `perl`, `ruby`, `uv`, `npx`, `npm`, `pnpm`, `yarn`, `java`, `env`, `xargs`, `awk`, `find`, `curl`, ... ya da `"*"`; `python3.13` gibi sürüm eki yok sayılır) ve hiçbir yol (`/...` ya da `~/...`) ile düz `-m` sabitlemeyen girdi, profilin sırlarını yazdırabilir. kasa bunu uyarır: `kasa profile ls` profil için `warning:` satırı yazar; `kasa run` ve `kasa profile test` eşleşen girdi riskliyse tek satır yazar; hepsi stderr'e gider (stdout'a dokunulmaz, komut yine çalışır). `kasa run` ayrıca audit'e `NOTE run <profil> risky allow entry: <girdi>` satırı yazar. Kilitli profiller denetlenmez (yalnız mutlak yol kabul ederler). Uyarıyı susturan bir ayar yoktur.

**Ortam.** Çocuk süreç ortamınızın tamamını miras almaz. Sabit bir `PATH`, profilin sırları ve bir değişken beyaz listesi alır (varsayılan: `HOME USER LOGNAME SHELL TMPDIR TERM COLORTERM NO_COLOR TZ LANG LC_* SSH_AUTH_SOCK`). Profil başına `"ortam": ["LANG", "LC_*", "MY_VAR"]` ile değiştirilir; `"ortam": []` yalnızca `PATH` ve sırlar demektir. Enjeksiyon değişkenleri (`DYLD_*`, `LD_*`, `BASH_ENV`, `GIT_*`, `NODE_*`, `PYTHON*`, proxy ve CA değişkenleri, ...) her zaman atılır; atılma, yalnızca değişken adıyla `NOTE` olarak günlüğe yazılır.

**Kilitli profiller.** Kullanıcı profil dosyasını siz, dolayısıyla sizin adınıza çalışan ajan da yazabilir. Yüksek değerli sırlar için profili root sahipli `/usr/local/etc/kasa/profiles.json` dosyasına koyun. Dosya ve tüm üst dizinleri root sahipli olmalı, grup/diğer yazamamalıdır; aksi halde kasa çalışmayı reddeder. Kilitli profiller aynı adlı kullanıcı profilini ezer, yalnızca `sudo` ile değişir, `allow` içinde mutlak yol vermelidir ve anahtarlarını başka hiçbir profil kullanamaz.

> Kilitli olmayan profiller bir kolaylıktır, güvenlik sınırı değildir. `profiles.json` dosyasını düzenleyebilen bir ajan, örneğin `smtp` host'unu başka bir sunucuya çevirip `kasa mail send` ile parolayı oraya gönderebilir. Değerli her şey için kilitli profil kullanın.

## Yedekler

Keychain dosyası macOS'a özeldir ve hiçbir yere kopyalanmaz. Taşınabilir biçim, `kasa export`'un yazdığı dosyadır: parolayla (scrypt) şifreli, ASCII armor'lı bir [age](https://age-encryption.org) dosyası. Sırları ve profilleri içerir.

```bash
kasa target add /Volumes/Backup/kasa      # hedef sadece bir dizindir
kasa target add ~/private-repo/backups
kasa target ls
# 2.4.0'dan beri hedefler yalnız root'a ait /usr/local/etc/kasa/profiles.json'da
# ("hedefler"). `target add|rm` yalnız insan içindir; o dosyaya senin adına
# yazamaz, çalıştıracağın tam `sudo /usr/bin/plutil ...` komutunu basar.
# ~/.config/kasa/profiles.json'da kalan hedefler yok sayılır; uyarı göç
# komutunu basar.

kasa unlock
kasa export                               # aynı şifreli blob her hedefe
kasa backup ls                            # ne nerede, ne kadar eski (30 günden sonra bayat)
```

Hedef; harici disk, NAS bağlantısı, bulut senkron klasörü ya da private bir git deposundaki dizin olabilir. `export` bir kez şifreler, kendi çıktısını çözerek doğrular, aynı blob'u her hedefe atomik olarak yazar, her dosyayı geri okuyup byte byte karşılaştırır. Bir hedef başarısız olursa komut sıfırdan farklı kodla çıkar.

**Yedek parolası.** `kasa backup-password set`, parolayı kasa keychain'inde ayrı bir servis altında saklar; böylece gözetimsiz export çalışır (örneğin [launchd](contrib/launchd/README.md) ile). Yeni parolalar en az 12 karakter olmalı ve dört karakter sınıfının hepsini içermelidir (büyük harf, küçük harf, rakam, noktalama). Parolayı ayarlamak ve silmek yalnızca insana açıktır; ajan kendi bildiği bir parolayı yerleştiremez. Mevcut yedeklerinizi açan parolayı girin; parolayı değiştirmek yalnızca yeni dosyaları etkiler.

**Ajan notu.** Ajan ortamında `export` keyfi yollara değil, yalnızca root'a ait kilitli dosyadaki hedeflere (ajan hedef ekleyemez) yazar ve yalnızca yedek parolası zaten kayıtlıysa çalışır.

**Geri yükleme**, yeni makinede bu sırayla:

```bash
kasa init
kasa unlock
kasa import kasa-backup-YYYYMMDD.age        # yedek parolasını sorar
```

`import`, `--overwrite` vermedikçe var olan anahtarların üzerine yazmaz. Yalnızca insan + TTY ile çalışır.

**Kasa olmadan.** `age` kurulu her makine yedeği açabilir. Sigortanız budur:

```bash
age -d kasa-backup-YYYYMMDD.age > contents.json
```

En az iki hedef tutun ve biri makineden ayrı olsun. Yedek bir git deposundaysa depo private olmalı, parola uzun olmalıdır: dosyaya erişen biri çevrimdışı kırmayı deneyebilir.

## Sertifika ve göç

Kalemler, güvenilen tek uygulaması kasa'nın kendisi olan bir erişim listesiyle yazılır. Kayıt, kasa'nın belirlenmiş gereksinimini (`identifier "kasa" and certificate leaf = H"<sha1>"`) tutar: `/usr/bin/security`, ad-hoc bir kopya ya da sizin başka herhangi bir süreciniz `errSecAuthFailed` alır (etkileşim kapalı olduğundan pencere de açılmaz).

**Yeniden derleme kasayı devirsiz okur (2.6.0).** Kasa `~/Library/Application Support/kasa/` altındadır. macOS, `~/Library/Keychains/` altındaki anahtarlıkta her kaleme, onu yazan kasa'nın cdhash'ini adlandıran bir partition list verir; kasa'nın Team ID'si yok, bu yüzden kaynağı değişmiş bir derleme orada aynı sertifikayla bile `errSecAuthFailed` aldı (2.5.x orada duruyordu, yeniden derlenemiyordu). Başka yerde kalemde partition list yoktur, sertifikaya bağlı erişim listesi yeter: aynı sertifika ve designated requirement ile imzalı her derleme okur, ad-hoc kopya ve `/usr/bin/security` hâlâ -25293 alır. Bu, macOS'un gözlenen ama belgelenmemiş davranışıdır; `TestUretimYenidenDerleme` sabitler, `make install` her seferinde `kasa acl yokla` ile (gerçek bir kalemi dener, değer yazmaz) yeniden denetler. Tam belgelenmiş tek kalıcı çözüm Team ID'li imzadır (ücretli Apple Developer hesabı).

### 2.5.x'ten yükseltme (kasa `~/Library/Keychains/` altında)

Elle taşınan anahtarlık dosyası kalemlerinin partition list'ini korur (ölçüldü); bu yüzden kalemler yeni bir kasaya yeniden yazılır. Kendi terminalinizde, bu sırayla, bir kez:

```bash
~/.local/bin/kasa unlock
~/.local/bin/kasa export ~/kasa-devir.age     # ESKİ kasa şifreli yedeğini yazar
make install DEVIR_YEDEK=~/kasa-devir.age     # yedek parolasını, sonra YENİ ana parolayı (iki kez) sorar,
                                              # her kalemi yeni kasaya yazar, eski dosyayı
                                              # kasa.keychain-db.eski yapar, kurar
kasa version && kasa export                   # 2.6.0; her kalem ve yedek parola okunuyor
```

Taşıma, eski dosya `.eski` olarak yeniden adlandırılınca biter ve bu en son yapılır. Yarıda kesilirse (Ctrl-C, kill, elektrik kesintisi) hiçbir şey kaybolmaz ama eski dosya yerinde durur ve "bitmedi" sayılan durum budur: `kasa status`, `kasa acl yokla` (çıkış 2) ve kasayı kullanan her komut yarı dolu kasayla çalışmak yerine "taşıma YARIM" der. Aynı satırı yeniden koşun: `make install DEVIR_YEDEK=~/kasa-devir.age` (ya da derleme dizininden `kasa acl tasi ~/kasa-devir.age`); yeni kasayı kullanır, eşit kalemleri atlar, kalanı yazar. Bayat yedeği (dışa aktarım eski kasa dosyasından eski: kurulu kasa ile yeniden export edin) ve geçerli UTF-8 olmayan değeri (JSON yedek onu birebir tutamaz) reddeder. Eski dosyadaki kasa sırrı olmayan kalemleri (başka servis) adıyla sayar; onlar yalnız eski dosyada kalır. Taşıma bitince bir şey silmeden önce doğrulayın: `kasa export` çalışmalı ve kaynağı değişmiş bir derlemeyle (kaynak değiştikten sonra herhangi bir `make install`) `kasa acl yokla` `ok` yazmalı. Ancak ondan sonra şifreli yedeği ve eski kasayı kendiniz silin: `rm -P ~/kasa-devir.age ~/Library/Keychains/kasa.keychain-db.eski`. Sonraki yeniden derlemeler (`make install`) bunların hiçbirini istemez; yoklama bir gün kalemleri okunamaz bulursa (örn. macOS değişirse) `make install` yine `DEVIR_YEDEK=` ister ve `kasa acl devral <dosya>` kalemleri yerinde yeniden yazar (öldürülen bir koşunun kasada bırakmadığı yedek kalemlerini de geri yazar). Kasa ya da korunacak kalem yoksa: `make install DEVIR_ATLA=1`.

### 2.5.0 öncesinden göç

Kendi terminalinizde, bu sırayla:

```bash
kasa target ls                      # bir yedek hedefi olmalı (kasa target add <dizin>)
kasa export                         # her zamanki şifreli yedeğiniz, ek güvence olarak
make cert && make install           # sertifika, imzalı derleme
kasa unlock
kasa acl migrate --dry-run          # her kalemi listeler: taşınacak / atlandı / ERROR
kasa acl migrate                    # şifreli yedeği yazar, geçici anahtarlıkta geri yüklemeyi
                                    # sınar, sonra kalem kalem taşır
kasa acl migrate                    # yine: her kalem "skipped" der (idempotent)
kasa ls && kasa run <profil> -- <komut>
```

Eski kalemler eski yolla okunur (`security find-generic-password -g`; eski ACL'nin güvendiği tek okuyucu), silinir ve aynı etiket, tür, açıklama, servis ve hesapla, kasa'nın kendi ACL'iyle yeniden yazılır. Her kalem kasa ile geri okunup bayt bayt karşılaştırılır; uyuşmazlıkta bellekteki değer hemen yeniden yazılır ve işlem durur. `kasa-yedek-parola` kalemi en son taşınır. Hiçbir şey yerinde düzenlenmez, özel API kullanılmaz. Yedek yazılamaz ya da geri yüklenemezse hiçbir şey değişmez.

### Sertifika kaybı

1. **`.p12` elinizde.** `make cert-hazir && make install` çalıştırın (`.p12`'yi içe aktarır, parolasını sorar ve SHA-1'i `local.mk`'ye yazar; ya da kendiniz alın: `security import kasa-signing-cert.p12 -k ~/Library/Keychains/login.keychain-db -T /usr/bin/codesign` ya da çift tıklayın). Kimlik geri geldi; kalemler yeniden okunur. Geri yükleme sertifikaya bağlı değildir: `.p12`'yi kendi parolası korur.
2. **Sertifika tamamen kayıp.** Yenisini üretin ve kasayı şifreli yedekten yeniden kurun: kalemler yeni sertifikayla yazılır, eskiler önce kaldırılır.

```bash
./contrib/make-cert.sh --force --p12 ~/kasa-signing-cert-2.p12   # yeni sertifika
make install
mv ~/Library/Application\ Support/kasa/kasa.keychain-db ~/kasa-old-vault.keychain-db   # eski, okunamayan kalemler
kasa init && kasa unlock
kasa import <yedeğiniz>.age         # kalemler yeni ACL ile yazılır
```

`kasa ls` ve bir `kasa run` çalışınca `~/kasa-old-vault.keychain-db` dosyasını silin. Ana parola, kayıp sertifikaya bağlı kalemleri kurtarmaz.

## Güvenlik modeli

Kısaca: sırlar ayrı, otomatik kilitlenen bir keychain'de durur; ham okuma yalnızca insana açıktır; ajanlar değerlere yalnızca allow listeli `kasa run` ya da yetenek komutlarıyla ulaşır; sırlar ve parolalar hiçbir alt sürecin argümanlarına girmez (yazma Security.framework üzerinden, okuma boru üzerinden döner); `run` sabit `PATH` ve ortam beyaz listesi kullanır; yüksek değerli sırlar root sahipli kilitli profillerle korunabilir; her erişim denetim günlüğüne yazılır.

İnsan/ajan guard'ı (ajan işaretçi değişkenleri ve TTY kontrolü) **en iyi çabalı** bir engeldir. Aynı kullanıcı olarak çalışan bir ajan, kararlı da olsa prompt-injection'a uğramış da olsa onu atlatabilir. Asıl sınırlar ayrı kilitli keychain, ajanınızın izin kuralları ve root sahipli kilitli profillerdir.

Tam tehdit modeli, kasa'nın neye karşı koruyup neye karşı korumadığı ve bilinen artık riskler [SECURITY.md](SECURITY.md) dosyasındadır (İngilizce).

## Proje yapısı

- `cmd/kasa/` - Go kaynağı (tek `main` paketi) ve testleri
- `docs/` - ek belgeler (ajan entegrasyonu)
- `skills/` - kasa için Claude Code skill'i
- `contrib/` - isteğe bağlı eklentiler (launchd ajanları)
- `assets/` - README görselleri

Go modül yolu `github.com/eirikaleid/kasa`'dır; `make install` `./cmd/kasa`'yı derler.

## Derleme seçenekleri

```bash
make install BINDIR=~/bin
make install TRUSTED_DIRS="~/bin:/opt/tools/bin" DEV_ROOT="~/src"
```

| Değişken | Anlamı |
|---|---|
| `BINDIR` | Kurulum dizini (varsayılan `~/.local/bin`) |
| `TRUSTED_DIRS` | İki nokta ile ayrılmış ek dizinler; çıplak allow girdisi buralara çözülebilir, çocuğun `PATH`'ine de eklenir |
| `DEV_ROOT` | Proje kökü; `<kök>/**/.venv/bin` ve `venv/bin` güvenilir olur, symlink'ler kökün altına gidebilir |

Bunlar bilerek derleme anında ikiliye gömülür. Çalışma anında okunan bir yapılandırma dosyasını, kasa'nın karşı korunduğu ajanlar yazabilirdi; kendi dizinlerini ekleyip allow kontrolünü aşarlardı. Derleme ayrıca ikiliyi hardened runtime ile imzalar; böylece `dyld`, `kasa`'nın kendisi için `DYLD_*` değişkenlerini yok sayar. cgo gerekir (ev dizini `$HOME`'dan değil hesap veritabanından okunur).

Bunların derlemeler arasında kaybolmaması için [`local.mk.example`](local.mk.example) dosyasını `local.mk` olarak kopyalayın (git'e girmez). Makefile onu dahil eder; yalın `make install` aynı değerleri gömer, komut satırından verilen değer yine önceliklidir. Bu dosya yoksa yalın `make install` ikisini de boş derler ve venv ya da `TRUSTED_DIRS` komutları eşleşmez.

Diğer hedefler: `make build`, `make test`, `make vet`, `make clean`.

## Bilinen sınırlamalar

- Yalnızca macOS. kasa, Security framework'üne ve `security` keychain araçlarına dayanır.
- kasa'nın imza sertifikasına ihtiyacı vardır ([Sertifika ve göç](#sertifika-ve-göç)); onsuz kasa'nın yazdığı kalemler okunamaz.
- Ajan guard'ı en iyi çabalıdır, güvenlik sınırı değildir ([SECURITY.md](SECURITY.md)).
- Kilitli olmayan profiller kolaylıktır; yüksek değerli sırlar için kilitli profil kullanın.

## Lisans

[MIT](LICENSE)
