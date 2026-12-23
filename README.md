<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg">
  <img src="assets/logo.svg" width="96" alt="Unfence logosu">
</picture>

# Unfence

Türkiye'deki DNS ve DPI engellerini aşan, bütün uygulamalarda reklam ve izleyici engelleyen Windows uygulaması. Eski adı SplitHello.

**[İndir (Windows 10/11, x64)](https://github.com/icguner/Unfence/releases/latest/download/Unfence-Setup.exe)** · [English](README.en.md)

<img src="docs/images/panel.png" width="640" alt="Unfence paneli, Özet sayfası">

## Ne yapar

- **DPI engeli:** Bir site engelliyse bunu ilk bağlantıda fark eder, sonraki bağlantılarda site adını sağlayıcının cihazından gizler. Çalışan yöntemi ağ ve site bazında hatırlar. Engelli olmayan sitelere dokunmaz.
- **DNS engeli:** Adres sorgularını şifreleyip Cloudflare, Google, AdGuard veya DNS.SB'ye sorar. Biri yanıt vermezse diğerine geçer.
- **Reklam ve izleyiciler:** [HaGeZi](https://github.com/hagezi/dns-blocklists) ve [AdGuard](https://github.com/AdguardTeam/AdGuardSDNSFilter) listelerindeki adresleri tarayıcıda, oyunda ve diğer uygulamalarda engeller. Listeler her gün güncellenir.

## Kurulum

Kurulum dosyasını çalıştır, sonra ayar yapman gerekmez. Yönetici izni yalnızca kurulumda istenir. Saatin yanındaki simgeye çift tıklayınca panel açılır.

Sürümler henüz imzalı değil. SmartScreen uyarırsa **Ek bilgi → Yine de çalıştır** seç.

## Sınırlar

- Reklam içerikle aynı adresten geliyorsa ayrılamaz: YouTube, Twitch, Spotify, Instagram. Tarayıcıda bunlar için uBlock Origin gibi bir eklenti gerekir.
- IP adresi engellenmiş siteler açılmaz.
- Engelli bir siteye ilk giriş bir kez başarısız olabilir. Sayfayı yenile.

## Sorun giderme

- **Yanlışlıkla engellenen site:** Panelin **Özet** sayfasında **İzin ver** seç. Orada yoksa adresini **Reklam Engelleme** sayfasındaki izin listesine ekle.
- **Sorun çıkaran uygulama:** Paneldeki **Uygulamalar** sayfasında hariç tut. Reklam engeli hariç tutulan uygulamada da geçerlidir; gereken adrese izin ver.
- **Antivirüs uyarısı:** Unfence paketleri [WinDivert](https://github.com/basil00/WinDivert) sürücüsüyle yakalar. Bazı antivirüsler bu sürücüyü tehdit sayar.
- **Mavi ekran:** WinDivert, başka ağ sürücüleriyle çakışabilir. AdGuard for Windows ve bazı Kaspersky sürümleri için bildirilmiş çökmeler var. Windows bir haftada iki kez mavi ekran verirse Unfence kendiliğinden başlamaz; simgenin menüsünden **Başlat** ile açılır.
- **DNS sağlayıcılarının hepsi engelliyse:** **DNS** sayfasından kendi ücretsiz Cloudflare hesabına yedek bir Worker kurabilirsin. [Node.js](https://nodejs.org) 20+ gerekir.

## Gizlilik

Unfence'in sunucusu yoktur ve veri toplamaz. Adres sorguların seçtiğin DNS sağlayıcısına gider. Ayarlar ve öğrenilen siteler `C:\ProgramData\SplitHello` klasöründe kalır.

## Derleme

Rust ve Windows SDK gerekir. Kurulum dosyası için ayrıca [Inno Setup 6](https://jrsoftware.org/isinfo.php).

```
cargo build --release
installer\fetch-windivert.ps1
installer\build.ps1
```

Komut satırı seçenekleri: `unfence.exe --help`

## Lisans

MIT. WinDivert LGPLv3/GPLv2 ile dağıtılır. HaGeZi ve AdGuard listeleri GPL-3.0'dır ve çalışırken indirilir.
