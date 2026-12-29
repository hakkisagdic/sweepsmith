"""The words of a suggestion list, in English and Turkish.

One line says what it is, where, how much space it gives back (apart from what is shared with
something else), when it was last used, what happens without it, how it comes back, and the risk.
"""

from __future__ import annotations

import time
from collections.abc import Sequence
from dataclasses import dataclass

from sweepsmith.answers import LineResult
from sweepsmith.suggest import ASK, GIB, LOW, SAFE, Line, SuggestionList, left_counts

LANGUAGES = ("en", "tr")
DEFAULT_MAX_LINES = 10
_MIB = 1024**2


@dataclass(frozen=True)
class KindText:
    """Words for one kind: one thing, several things, and the effect of removing them."""

    one: str
    many: str
    effect: str


_EN: dict[str, KindText] = {
    "cache": KindText("{name} cache", "{n} app caches ({some})", "the app builds it again, slower the first time"),
    "deps": KindText("packages of {name}", "packages of {n} projects ({some})", "the next build downloads them again"),
    "build": KindText("build output {name}", "build output of {n} projects ({some})", "the next build makes it again"),
    "worktree": KindText("checkout {name}", "{n} checkouts of landed work ({some})", "nothing is lost, the work is in the main branch"),
    "clone": KindText("copies {name} made of itself ({n})", "copies {name} made of itself ({n})", "the browser makes a new one when it needs it"),
    "test-temp": KindText("test leftovers {name}", "{n} folders of test leftovers", "the tests make them again"),
    "temp": KindText("old temp folder entries ({n})", "old temp folder entries ({n})", "no loss is expected, nothing touched them for days"),
    "run-folder": KindText("old run folder {name}", "{n} old run folders ({some})", "its records are gone"),
    "leftover": KindText("data of the removed app {name}", "data of {n} removed apps ({some})", "its settings and what you wrote in it are gone"),
    "model": KindText("model {name}", "{n} models ({some})", "a published model can be downloaded again, one made here cannot"),
    "docker-image": KindText("Docker image {name}", "{n} Docker images ({some})", "it is downloaded or built again"),
    "docker-cache": KindText("Docker build cache", "Docker build cache", "the next image builds are slower"),
    "container": KindText("Docker container {name}", "{n} Docker containers ({some})", "what is only inside it is gone"),
    "simulator": KindText("iOS simulator {name}", "{n} iOS simulators ({some})", "the test data in it is gone"),
    "backup": KindText("old backup {name}", "{n} old backups ({some})", "newer copies stay"),
    "app": KindText("app {name}", "{n} apps ({some})", "it must be installed again"),
    "tool": KindText("command line tool {name}", "{n} command line tools ({some})", "it must be installed again"),
    "dotfile": KindText("hidden folder {name}", "{n} hidden folders without an owner ({some})", "the settings of that tool are gone"),
    "logs": KindText("logs {name}", "{n} log folders ({some})", "old records are gone"),
    "branch": KindText("landed branches of {name}", "landed branches of {n} repositories", "the work is in the main branch"),
    "job": KindText("dead background job {name}", "{n} dead background jobs ({some})", "its program is missing anyway"),
    "download": KindText("unfinished download {name}", "{n} unfinished downloads ({some})", "the finished file stays"),
    "other": KindText("{name}", "{n} other things ({some})", "unknown"),
}

_TR: dict[str, KindText] = {
    "cache": KindText("{name} önbelleği", "{n} uygulama önbelleği ({some})", "uygulama kendisi yeniden yapar, ilk açılış yavaşlar"),
    "deps": KindText("{name} paketleri", "{n} projenin paketleri ({some})", "sonraki derlemede yeniden iner"),
    "build": KindText("{name} derleme çıktısı", "{n} projenin derleme çıktısı ({some})", "sonraki derlemede yeniden oluşur"),
    "worktree": KindText("{name} çalışma kopyası", "{n} inmiş işin çalışma kopyası ({some})", "kayıp yok, iş ana dalda"),
    "clone": KindText("{name} tarayıcısının kendi kopyaları ({n})", "{name} tarayıcısının kendi kopyaları ({n})", "tarayıcı gerekince yenisini yapar"),
    "test-temp": KindText("{name} test artığı", "{n} test artığı klasör", "testler yeniden üretir"),
    "temp": KindText("geçici klasördeki {n} eski öğe", "geçici klasördeki {n} eski öğe", "kayıp beklenmez, günlerdir dokunan yok"),
    "run-folder": KindText("eski koşu klasörü {name}", "{n} eski koşu klasörü ({some})", "o koşunun kayıtları gider"),
    "leftover": KindText("kaldırılmış {name} uygulamasının verisi", "kaldırılmış {n} uygulamanın verisi ({some})", "ayarları ve içine yazdıkların gider"),
    "model": KindText("{name} modeli", "{n} model ({some})", "hazır bir model yeniden iner, burada yapılmış olan geri gelmez"),
    "docker-image": KindText("Docker imajı {name}", "{n} Docker imajı ({some})", "gerektiğinde yeniden iner ya da derlenir"),
    "docker-cache": KindText("Docker derleme önbelleği", "Docker derleme önbelleği", "sonraki imaj derlemeleri yavaşlar"),
    "container": KindText("Docker kabı {name}", "{n} Docker kabı ({some})", "yalnız içinde duran veri gider"),
    "simulator": KindText("{name} iOS simülatörü", "{n} iOS simülatörü ({some})", "içindeki deneme verisi gider"),
    "backup": KindText("eski yedek {name}", "{n} eski yedek ({some})", "yeni kopyalar kalır"),
    "app": KindText("{name} uygulaması", "{n} uygulama ({some})", "gerekirse yeniden kurulur"),
    "tool": KindText("{name} komut satırı aracı", "{n} komut satırı aracı ({some})", "gerekirse yeniden kurulur"),
    "dotfile": KindText("{name} gizli klasörü", "{n} sahipsiz gizli klasör ({some})", "o aracın ayarları gider"),
    "logs": KindText("{name} günlükleri", "{n} günlük klasörü ({some})", "eski kayıtlar gider"),
    "branch": KindText("{name}", "{n} deponun inmiş dalları", "iş ana dalda"),
    "job": KindText("ölü arka plan işi {name}", "{n} ölü arka plan işi ({some})", "programı zaten yok"),
    "download": KindText("yarım indirme {name}", "{n} yarım indirme ({some})", "tamamlanmış dosya kalır"),
    "other": KindText("{name}", "{n} başka şey ({some})", "ne olacağı bilinmiyor"),
}

_WORDS: dict[str, dict[str, str]] = {
    "en": {
        "head": "Clean-up suggestions, list {id}: {n} lines, up to {size} back once the Trash is emptied. Until then what was moved can be put back.",
        "head_none": "Nothing to suggest for cleaning now.",
        "frees": "{size} back",
        "shared": "{size} more is shared",
        "last": "last used {date}",
        "without": "Without it: {effect}",
        "back_cmd": "comes back with {cmd}",
        "no_trash": "Cannot be put back from the Trash",
        SAFE: "Safe",
        ASK: "Your call",
        "unsure": "not sure: {why}",
        "low": "Small gains",
        "more": "{n} more lines are in the full list.",
        "left": "Not suggested: {n}.",
        "trash": "Trash: {size}.",
        "procs": "Stray processes: {n}, {size} of memory (not stopped).",
        "question": 'Which ones should go? Example: "1, 3". For one you never want to see again: "not 2".',
        "waiting": "This list still waits for an answer.",
        "moved": "{number}. {what}: {n} moved to the Trash, {size} back once it is emptied.",
        "would": "{number}. {what}: {n} would move to the Trash, {size} back once it is emptied.",
        "skipped": "{number}. {what}: {n} stayed ({why}).",
        "command": "{number}. {what}: goes with its own command: {cmd}",
        "declined": "Not suggested again: {what}.",
        "dry": "Nothing was moved: this was a trial (--yes moves).",
        "decimal": ".",
        "months": "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec",
        "unknown": "unknown",
    },
    "tr": {
        "head": "Temizlik önerisi, liste {id}: {n} satır, Çöp boşalınca en çok {size} açılır. Taşınanlar o zamana kadar geri gelir.",
        "head_none": "Şu an temizlik için önerecek bir şey yok.",
        "frees": "{size} açılır",
        "shared": "{size} ortak, açılmaz",
        "last": "son kullanım {date}",
        "without": "Silinirse {effect}",
        "back_cmd": "{cmd} ile geri gelir",
        "no_trash": "Çöp'e gitmez, geri alınmaz",
        SAFE: "Güvenli",
        ASK: "Sana sorulur",
        "unsure": "emin değilim: {why}",
        "low": "Kazancı küçük olanlar",
        "more": "{n} satır daha tam listede.",
        "left": "Önermediğim: {n}.",
        "trash": "Çöp: {size}.",
        "procs": "Başıboş süreç: {n}, {size} bellek (kapatmıyorum).",
        "question": 'Hangileri gitsin? Örnek: "1, 3". Bir daha görmek istemediğin için "2 hayır" yaz.',
        "waiting": "Bu liste hâlâ cevap bekliyor.",
        "moved": "{number}. {what}: {n} öğe Çöp'e taşındı, Çöp boşalınca {size} açılır.",
        "would": "{number}. {what}: {n} öğe Çöp'e taşınırdı, Çöp boşalınca {size} açılırdı.",
        "skipped": "{number}. {what}: {n} öğe yerinde kaldı ({why}).",
        "command": "{number}. {what}: kendi komutuyla silinir: {cmd}",
        "declined": "Bir daha önerilmeyecek: {what}.",
        "dry": "Hiçbir şey taşınmadı: bu bir denemeydi (--yes taşır).",
        "decimal": ",",
        "months": "Oca Şub Mar Nis May Haz Tem Ağu Eyl Eki Kas Ara",
        "unknown": "bilinmiyor",
    },
}

# Reasons are written in English by the checks; these are the ones a reader of a list meets.
_REASONS_TR = (
    ("in use", "kullanımda"),
    ("used by running process", "kullanımda"),
    ("open handle", "kullanımda"),
    ("holds keys or passwords", "anahtar ya da parola var"),
    ("holds keys, conversations", "içinde anahtar ya da konuşma var"),
    ("holds conversations", "konuşma geçmişi"),
    ("personal folder", "kişisel klasör"),
    ("the owner keeps it", "dokunma listende"),
    ("holds an excluded path", "dokunma listende"),
    ("folder of this tool", "bu aracın kendi klasörü"),
    ("too wide a folder", "çok geniş bir klasör"),
    ("belongs to the system", "sistemin klasörü"),
    ("a Docker volume holds data", "Docker veri alanı"),
    ("the only copy", "tek kopya olabilir"),
    ("another job cleans it", "başka iş zaten temizliyor"),
    ("a link", "bir bağlantı"),
    ("refused before", "daha önce istemedin"),
    ("holds documents", "içinde belgelerin var"),
    ("its work has not landed", "işi ana dala inmemiş"),
    ("already gone", "zaten yok"),
    ("something else is there now", "yerinde artık başka bir şey var"),
    ("the scan no longer lists it", "artık temizlenebilir görünmüyor"),
    ("changed after the list was made", "listeden sonra değişmiş"),
    ("not moved", "taşınamadı"),
    ("holds a configured root", "ayarlı bir klasör içeriyor"),
    ("time limit reached", "ölçüm süresi yetmedi"),
    ("cannot read", "okunamadı"),
    ("cannot stat", "okunamadı"),
    ("lsof", "kullanımda mı bilinmiyor"),
    ("unsure", "emin değilim"),
    ("another volume inside", "içinde başka bir disk var"),
)


def reason_text(reason: str, lang: str) -> str:
    """A check's reason in the reader's language (unfinished work is the usual rest)."""
    if lang == "en":
        return reason
    for start, words in _REASONS_TR:
        if reason.startswith(start):
            return words
    return "içinde bitmemiş iş var"


def size_text(size: int, lang: str) -> str:
    """'4.1 GB' (or '4,1 GB'); megabytes under a tenth of a gigabyte."""
    if size < GIB / 10:
        number = f"{size / _MIB:.0f} MB"
    elif size < 100 * GIB:
        number = f"{size / GIB:.1f} GB"
    else:
        number = f"{size / GIB:.0f} GB"
    return number.replace(".", _WORDS[lang]["decimal"])


def date_text(when: float | None, lang: str) -> str:
    """'12 Dec', with the year when it is not this one."""
    words = _WORDS[lang]
    if when is None or when <= 0:
        return words["unknown"]
    then = time.localtime(when)
    month = words["months"].split()[then.tm_mon - 1]
    year = "" if then.tm_year == time.localtime().tm_year else f" {then.tm_year}"
    return f"{then.tm_mday} {month}{year}"


def _names(line: Line, limit: int = 2) -> str:
    shown = ", ".join(line.names[:limit])
    return shown + ("…" if len(line.names) > limit else "")


def what_text(line: Line, lang: str) -> str:
    """What the line is about."""
    texts = _TR if lang == "tr" else _EN
    text = texts.get(line.kind, texts["other"])
    several = len(line.names) > 1
    count = len(line.names) if several else max(1, len(line.members))
    form = text.many if several else text.one
    return form.format(name=line.names[0] if line.names else "", n=count, some=_names(line))


def _where(line: Line, *, full: bool) -> str:
    """The place, cut to its last two parts when it is long and not in the home folder."""
    parts = line.where.split("/")
    if full or line.where.startswith("~") or len(line.where) <= 48 or len(parts) < 4:
        return line.where
    return "…/" + "/".join(parts[-2:])


def line_text(line: Line, lang: str, *, full: bool = False) -> str:
    """One line of the list."""
    words = _WORDS[lang]
    texts = _TR if lang == "tr" else _EN
    where = f" ({_where(line, full=full)})" if line.where else ""
    size = words["frees"].format(size=size_text(line.frees, lang))
    if line.shared >= _MIB:
        size += f" ({words['shared'].format(size=size_text(line.shared, lang))})"
    if line.last_used is not None:
        size += ", " + words["last"].format(date=date_text(line.last_used, lang))
    parts = [size, words["without"].format(effect=texts.get(line.kind, texts["other"]).effect)]
    if line.commands:
        parts.append(words["no_trash"])
    risk = words[line.risk]
    if line.unsure:
        risk += f" ({words['unsure'].format(why=reason_text(line.unsure, lang))})"
    parts.append(risk)
    what = what_text(line, lang)
    if not (line.names and what.startswith(line.names[0])):
        what = what[:1].upper() + what[1:]
    return f"{line.number}. {what}{where}: {'. '.join(parts)}."


def _footer(found: SuggestionList, lang: str) -> str:
    words = _WORDS[lang]
    parts = []
    if found.left:
        parts.append(words["left"].format(n=len(found.left)))
    if found.trash_bytes is not None:
        parts.append(words["trash"].format(size=size_text(found.trash_bytes, lang)))
    if found.processes:
        memory = sum(int(p.get("bytes") or 0) for p in found.processes)
        parts.append(words["procs"].format(n=len(found.processes), size=size_text(memory, lang)))
    return " ".join(parts)


def short_text(
    found: SuggestionList, lang: str, *, max_lines: int = DEFAULT_MAX_LINES, waiting: bool = False
) -> str:
    """The message for a person: never more than ``max_lines`` lines."""
    words = _WORDS[lang]
    footer = _footer(found, lang)
    if not found.lines:
        return "\n".join(part for part in (words["head_none"], footer) if part) + "\n"
    total = size_text(sum(line.frees for line in found.lines), lang)
    head = words["head"].format(id=found.list_id, n=len(found.lines), size=total)
    if waiting:
        head += f" {words['waiting']}"
    room = max(1, max_lines - 2 - bool(footer))
    shown = _pick_shown(found.lines, room)
    hidden = len(found.lines) - len(shown)
    if hidden and footer:
        footer = f"{words['more'].format(n=hidden)} {footer}"
    ask = words["question"]
    if hidden and not footer:
        ask = f"{words['more'].format(n=hidden)} {ask}"
    rows = [head, *(line_text(line, lang) for line in shown)]
    if footer:
        rows.append(footer)
    rows.append(ask)
    return "\n".join(rows) + "\n"


def _pick_shown(lines: Sequence[Line], room: int) -> list[Line]:
    """The biggest ones, but always one place for the small gains when there are any."""
    if len(lines) <= room:
        return list(lines)
    small = [line for line in lines if line.group == LOW]
    main = [line for line in lines if line.group != LOW]
    if not small or room < 2:
        return list(lines[:room])
    head = main[: room - 1]
    return head + small[: room - len(head)]


def full_text(found: SuggestionList, lang: str) -> str:
    """Everything: all lines, their commands, what was left out and why, large folders, notes."""
    words = _WORDS[lang]
    if not found.lines:
        return short_text(found, lang)
    total = size_text(sum(line.frees for line in found.lines), lang)
    rows = [words["head"].format(id=found.list_id, n=len(found.lines), size=total)]
    low_named = False
    for line in found.lines:
        if line.group == LOW and not low_named:
            rows += ["", words["low"]]
            low_named = True
        rows.append(line_text(line, lang, full=True))
        if line.back:
            rows.append(f"   {words['back_cmd'].format(cmd=line.back)}")
        rows.extend(f"   $ {command}" for command in line.commands)
        if len(line.names) > 2:
            rows.append(f"   {', '.join(line.names)}")
    rows.append("")
    for reason, count in left_counts(found.left).most_common():
        rows.append(f"- {reason_text(reason, lang)}: {count}")
    rows.extend(f"- {size_text(int(r['bytes'] or 0), lang)} {r['path']}" for r in found.large)
    rows.extend(f"- pid {p['pid']}: {p['command']}" for p in found.processes)
    rows.extend(f"- {note}" for note in found.notes)
    footer = _footer(found, lang)
    if footer:
        rows.append(footer)
    rows.append(words["question"])
    return "\n".join(rows) + "\n"


def result_text(
    results: Sequence[LineResult],
    lines: Sequence[Line],
    declined: Sequence[Line],
    lang: str,
    *,
    dry: bool,
) -> str:
    """What an answer did."""
    words = _WORDS[lang]
    by_number = {line.number: line for line in lines}
    rows: list[str] = []
    for result in results:
        what = what_text(by_number[result.number], lang)
        for command in result.commands:
            rows.append(words["command"].format(number=result.number, what=what, cmd=command))
        if result.moved:
            rows.append(
                words["would" if dry else "moved"].format(
                    number=result.number,
                    what=what,
                    n=len(result.moved),
                    size=size_text(result.frees, lang),
                )
            )
        if result.skipped:
            whys = list(dict.fromkeys(reason_text(reason, lang) for _, reason in result.skipped))
            rows.append(
                words["skipped"].format(
                    number=result.number, what=what, n=len(result.skipped), why=", ".join(whys[:3])
                )
            )
    if declined:
        rows.append(words["declined"].format(what="; ".join(what_text(x, lang) for x in declined)))
    if dry:
        rows.append(words["dry"])
    return "\n".join(rows) + "\n"


__all__ = [
    "DEFAULT_MAX_LINES",
    "LANGUAGES",
    "full_text",
    "line_text",
    "reason_text",
    "result_text",
    "short_text",
    "size_text",
    "what_text",
]
