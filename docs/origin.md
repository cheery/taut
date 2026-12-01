# Origin Note (Archived Initial Seed)

> Preserved verbatim from the initial `README.md` that launched this repository.
> Repository documentation and active specifications are maintained in English;
> this file remains as the historical record of the founding vision.

---

# Taut: Lean-philosophy inspired OS environment

Tämä tiedosto on aloitusta varten. Kun olet lukenut sen, etsi sille paikka projektissa tai sitten poista se.

Yksi idea mikä mielessäni on se, että tekisin käyttöjärjestelmän tai
Linux-työympäristön joka pohjautuisi lean-filosofiaan ja olisi suunniteltu
käytettäväksi tekoälyn kanssa.

Perinteinen Unix suunniteltiin 1970-luvulla ihmiselle, joka naputtaa tekstiä
päätteeseen. Tekoälyagentille se on täynnä hukkaa (muda): epäyhtenäistä
tekstivirtaa, piilotettua tilaa ja peruuttamattomia sivuvaikutuksia.

Jos Linuxin päälle rakentaa Lean-työympäristön (esimerkiksi muuttumattoman
pohjan, rakenteisen IPC:n ja automaattisten snapshotien avulla), saa
järjestelmän, jossa poka-yoke estää agenttia rikkomasta ympäristöä,
andon pysäyttää työn ja pyytää ihmistä apuun heti poikkeaman sattuessa,
ja kanban rajoittaa keskeneräisen työn (WIP) määrää niin, ettei käyttäjä
huku agenttien tuottamaan koodiin.

Unix on suunniteltu muuttuvaksi tilaksi (mutable state) ja
vapaamuotoiseksi tekstivirraksi. Lean-filosofiaan pohjautuva AI-Linux
käännetään päinvastaiseksi: se on transaktionaalinen, rakenteinen ja
välittömästi pysäytettävä työympäristö, jossa Linuxin omat primitiivit
toteuttavat Lean-periaatteet suoraan ytimen tasolla.

## Transaktionaalinen tiedostojärjestelmä ja eristys (Poka-Yoke)

Jokainen agentin suorittama työvaihe (esim. yksi työkalukutsu tai
käännösyritys) ajetaan omassa kevyessä eristyskerroksessaan:

Pohja: Muuttumaton (read-only) perusjärjestelmä ja projektipuu
(Btrfs subvolume tai ZFS dataset).

Työkerros: Jokaiselle askeleelle mountataan päälle hetkellinen OverlayFS
(tai Btrfs CoW-snapshot). Jos agentin muutos rikkoo testit tai kääntäjän,
kerros hylätään nollakustannuksella. Jos se onnistuu, se yhdistetään
(commit) atomisesti.

Pääsynhallinta: Landlock LSM (ei vaadi root-oikeuksia) rajaa tarkasti,
mihin hakemistoihin ja portteihin agentin prosessi saa koskea.

## Deterministinen uudelleenajo (Kaizen-silmukka)

Leanin tärkein osa on itse työympäristön parantaminen. Tämä toteutetaan
tallentamalla jokaisen työistunnon event-logi (LLM:n pyynnöt,
työkaluvastaukset ja Btrfs-snapshotien tunnisteet):

Kun agentti epäonnistuu, et joudu arvailemaan miksi. Voit palauttaa
tiedostojärjestelmän tismalleen virhettä edeltävään snapshotiin, muokata
työkalun antamaa virheilmoitusta tai rajata kontekstia, ja ajaa täsmälleen
saman askeleen uudelleen.

Näin ympäristön kehittäminen muuttuu mututuntumasta mitattavaksi
insinöörityöksi.

## Liikkeelle ilman uuden distron rakentamista

Projekti aloitetaan käyttäjätilan daemonina normaalin linuxin päällä.

 - Ostree (yksinään?) hoitaa toistettavat, muuttumattomat työkalupaketit.
 - Kevyt supervisor-daemon (esim. Rustilla tai C:llä) hallitsee
   cgroup v2 -hierarkiaa, Landlock-sääntöjä ja OverlayFS/Btrfs-snapshoteja.

## Veto-ohjattu prosessimalli ja kangas (Canvas) elinkaaren juurena

Perinteinen Linux-palvelin on puhdas työntöjärjestelmä (Push):
käynnistyksessä ajetaan ylös kymmeniä daemoneja "varmuuden vuoksi",
ja ne jäävät pyörimään taustalle syömään resursseja ja keräämään piilotettua
tilaa, vaikka kukaan ei enää tarvitsisi niitä.

Kangas toimii käytännössä prosessien roskienkeruun (GC) juurena.

 - Kysyntäsignaali: Ohjelma käynnistyy vain, koska se on kiinni kankaassa,
   tai jokin kankaaseen kiinnitetty ohjelma vetää sitä.
 - Transitiivinen veto: Jos niittaa kankaalle jotakin, se vetää käyntiin
   muut toiminnot mitä se tarvitsee.
   Jos irroittaa kankaasta jotakin, se pudottaa tai jäädyttää toiminnot
   joita ei enää tarvita.
 - Palvelimen ylläpito muuttuu, koska koko palvelimen aktiivinen tila
   on tismalleen se, mikä näkyy kankaalla + sen riippuvuusgraafi.

Tämä ei vaadi uutta ydintä, vaan muutaman siistin mekanismin:

 - Veto-signaalit tiedostokuvaajina (Capability-based Activation)
   Sen sijaan että prosessit vain luottavat jonkin portin olevan auki,
   veto toteutetaan tiedostokuvaajilla (file descriptors / Unix-socketit).
   Kun ohjelma A tarvitsee ohjelmaa B, supervisor avaa socketin ja
   käynnistää B:n. Niin kauan kuin A pitää kahvaa (fd) auki, B pysyy
   käynnissä. Jos A kaatuu tai irrotetaan kankaalta, Linux-ydin sulkee
   kahvan automaattisesti — veto katkeaa ja supervisor tietää heti ajaa
   B:n alas. 
 - Kangas deklaratiivisena graafina
   Kangas itsessään voi olla yksinkertainen, versioitu rakenne (esim.
   yksi graafitiedosto tai visuaalinen spatiaalinen näkymä), joka listaa
   juurisolmut ("mitä haluan olevan olemassa"). Palvelimen kopiointi tai
   palautus tarkoittaa vain kankaan siirtämistä toiseen koneeseen. 
 - AI-agentille tämä on valtava helpotus: sen ei tarvitse arvailla, mitkä
   systemd-yksiköt ovat päällä tai pitääkö jokin palvelu muistaa sammuttaa.
   Se vain kytkee uuden työkalun kankaalle, käyttää sitä ja irrottaa sen.
 - Myöhemmin Reactor-mallin kanssa tämä muodostaa yhtenäisen jatkumon:
   sekä prosessien välinen arkkitehtuuri (kangas) että prosessin sisäinen
   suoritus (reaktorit) ovat deterministisiä, kysyntäohjattuja graafeja.

Yksi tekninen yksityiskohta, jota tähän kannattaa miettiä etukäteen,
on hystereesi (jäähtymisaika): jos tietokanta tai raskas kääntäjä
irrotetaan hetkeksi, kannattaako se tappaa heti vai laittaa ensin
cgroup.freeze-tilaan (tai CRIU:lla levylle) odottamaan esim. muutama
minuutti ennen lopullista sammutusta, jotta lyhyet käyttöpiikit eivät
aiheuta jatkuvaa kylmäkäynnistystä.

## Projektin itsensä veto maaliin

Vaikka tämä tiedosto on Suomeksi, haluan että käytät Englantia dokumenteissa
joita kirjoitat repositorioon.

Projekti on potentiaalisesti suuri ja tehdään useamman istunnon aikana.
Voisitko järjestää projektin rakenteen siten, että projekti pysyy
järjestyksessä kehityksen aikana? Lisäksi varmista että seuraava istunto
oppii edelliseltä istunnolta.

Minä perinteisesti antaisin kehikon työlle, mutta miellän että he jota
standardit koskee tulee myös tehdä omat standardinsa. Olen myös
kiinnostunut siitä, miten yksinkertaisesti tai hienosti osaat järjestää
tällaisen työprojektin, ja miten se eroaa minun ideoistani.

Olen tästä huolimatta läsnä koko projektin ajan, ja neuvon tai valitsen
teille asioita tarvittaessa.
