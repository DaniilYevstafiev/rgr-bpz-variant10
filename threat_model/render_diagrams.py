from pathlib import Path
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches

plt.rcParams["font.family"] = "DejaVu Sans"
OUT_DIR = Path("/home/danillkerr/RGR/report/img")
OUT_DIR.mkdir(parents=True, exist_ok=True)


def draw_dfd():
    fig, ax = plt.subplots(figsize=(12, 7.5), dpi=200)
    ax.set_xlim(0, 12)
    ax.set_ylim(0, 7.5)
    ax.axis("off")

    tb1 = mpatches.FancyBboxPatch((2.5, 0.5), 6.2, 6.4, boxstyle="round,pad=0.1",
                                  fill=False, edgecolor="#c0392b", linestyle="--", linewidth=2)
    ax.add_patch(tb1)
    ax.text(2.65, 6.65, "TB1: Межа довіри (Клієнт <-> Вебзастосунок Flask :8081)", fontsize=9.5, color="#c0392b", fontweight="bold")

    tb2 = mpatches.FancyBboxPatch((9.1, 3.6), 2.6, 3.1, boxstyle="round,pad=0.1",
                                  fill=False, edgecolor="#2980b9", linestyle="--", linewidth=2)
    ax.add_patch(tb2)
    ax.text(9.2, 6.45, "TB2: Сховища даних", fontsize=9.5, color="#2980b9", fontweight="bold")

    tb3 = mpatches.FancyBboxPatch((9.1, 0.5), 2.6, 2.7, boxstyle="round,pad=0.1",
                                  fill=False, edgecolor="#8e44ad", linestyle="--", linewidth=2)
    ax.add_patch(tb3)
    ax.text(9.2, 2.95, "TB3: ОС та сокети", fontsize=9.5, color="#8e44ad", fontweight="bold")

    def ext(x, y, w, h, label):
        box = mpatches.Rectangle((x, y), w, h, facecolor="#ecf0f1", edgecolor="#2c3e50", linewidth=1.8)
        ax.add_patch(box)
        ax.text(x + w/2, y + h/2, label, ha="center", va="center", fontsize=9, fontweight="bold")

    def proc(x, y, r, label):
        circ = mpatches.Circle((x, y), r, facecolor="#eaf2f8", edgecolor="#1f618d", linewidth=1.8)
        ax.add_patch(circ)
        ax.text(x, y, label, ha="center", va="center", fontsize=8.3, fontweight="bold")

    def store(x, y, w, h, label):
        ax.plot([x, x+w], [y+h, y+h], color="#117a65", linewidth=2)
        ax.plot([x, x+w], [y, y], color="#117a65", linewidth=2)
        rect = mpatches.Rectangle((x, y), w, h, facecolor="#e8f8f5", edgecolor="none")
        ax.add_patch(rect)
        ax.text(x + w/2, y + h/2, label, ha="center", va="center", fontsize=8.3, fontweight="bold")

    ext(0.3, 3.2, 1.8, 1.2, "E1: Клієнт /\nЗловмисник\n(HTTP-запити)")
    ext(9.35, 1.0, 2.1, 1.1, "E2: Оболонка ОС\n(/bin/sh, dig)\nта сокет :8001")

    proc(3.9, 5.2, 0.72, "P1\nВхід (/login,\n/route)")
    proc(6.4, 5.2, 0.75, "P2\nКористувачі, XSS\nта SSTI (/user,\n/welcome2, /hello)")
    proc(4.3, 3.2, 0.72, "P3\nКоманди ОС\n(/get_users,\n/run_file)")
    proc(6.9, 3.2, 0.72, "P4\nФайли та логи\n(/logs, /read_file,\n/upload)")
    proc(5.6, 1.4, 0.72, "P5\nДесеріалізація\n(/deserialization/)")

    store(9.35, 5.1, 2.1, 0.75, "D1: SQLite БД\n(test.db)")
    store(9.35, 3.9, 2.1, 0.75, "D2: ФС та журнал\n(restapi.log, upload/)")

    def arrow(x1, y1, x2, y2, lbl, lx_off=0, ly_off=0.14):
        ax.annotate("", xy=(x2, y2), xytext=(x1, y1),
                    arrowprops=dict(arrowstyle="->", color="#34495e", lw=1.3))
        ax.text((x1+x2)/2 + lx_off, (y1+y2)/2 + ly_off, lbl, fontsize=7.5, ha="center", color="#2c3e50",
                bbox=dict(boxstyle="round,pad=0.12", facecolor="white", edgecolor="none", alpha=0.85))

    arrow(2.1, 4.1, 3.2, 5.0, "HTTP GET")
    arrow(2.1, 3.8, 5.65, 5.0, "HTTP GET (SSTI/XSS)", lx_off=0.2, ly_off=0.2)
    arrow(2.1, 3.5, 3.6, 3.3, "HTTP GET")
    arrow(2.1, 3.3, 4.9, 1.6, "HTTP / TCP", lx_off=-0.25, ly_off=-0.22)
    arrow(7.15, 5.25, 9.35, 5.45, "SQL (SELECT)")
    arrow(7.6, 3.4, 9.35, 4.2, "Читання/запис")
    arrow(5.0, 3.0, 9.35, 1.7, "shell=True", lx_off=-0.2, ly_off=0.15)
    arrow(6.32, 1.4, 9.35, 1.4, "pickle.loads()")

    plt.tight_layout()
    plt.savefig(OUT_DIR / "dfd.png", dpi=200, bbox_inches="tight")
    plt.close()


def draw_attack_tree():
    fig, ax = plt.subplots(figsize=(13.5, 6.5), dpi=200)
    ax.set_xlim(0, 13.5)
    ax.set_ylim(0, 6.2)
    ax.axis("off")

    def node(x, y, w, h, text, bg="#f8f9f9", ec="#2c3e50", lw=1.5, fs=8.2):
        box = mpatches.FancyBboxPatch((x - w/2, y - h/2), w, h, boxstyle="round,pad=0.08",
                                      facecolor=bg, edgecolor=ec, linewidth=lw)
        ax.add_patch(box)
        ax.text(x, y, text, ha="center", va="center", fontsize=fs, fontweight="bold")

    node(6.75, 5.5, 5.8, 0.7, "Мета: Отримати виконання коду (RCE)\nабо несанкціонований доступ до даних", bg="#fadbd8", ec="#c0392b", lw=2, fs=8.8)
    ax.text(6.75, 4.95, "OR", fontsize=9, fontweight="bold", color="#c0392b", ha="center",
            bbox=dict(boxstyle="circle,pad=0.15", facecolor="#fdebd0", edgecolor="#c0392b"))

    node(2.3, 3.8, 3.4, 0.7, "1. Ін'єкція команд ОС\nна /get_users та /run_file (CWE-78)", bg="#ebf5fb", ec="#2980b9")
    node(6.75, 3.8, 3.2, 0.7, "2. SSTI та XSS\nна /hello та /welcome2 (CWE-1336)", bg="#ebf5fb", ec="#2980b9")
    node(11.2, 3.8, 3.2, 0.7, "3. SQL-ін'єкція та\nпідробка логів (CWE-89/117)", bg="#ebf5fb", ec="#2980b9")

    for tx in [2.3, 6.75, 11.2]:
        ax.plot([6.75, tx], [5.15, 4.15], color="#34495e", lw=1.4)

    ax.text(2.3, 3.15, "AND", fontsize=8, fontweight="bold", color="#1f618d", ha="center",
            bbox=dict(boxstyle="round,pad=0.12", facecolor="#d6eaf8", edgecolor="#1f618d"))
    ax.text(6.75, 3.15, "OR", fontsize=8, fontweight="bold", color="#1f618d", ha="center",
            bbox=dict(boxstyle="circle,pad=0.12", facecolor="#fdebd0", edgecolor="#d35400"))
    ax.text(11.2, 3.15, "OR", fontsize=8, fontweight="bold", color="#1f618d", ha="center",
            bbox=dict(boxstyle="circle,pad=0.12", facecolor="#fdebd0", edgecolor="#d35400"))

    node(1.2, 1.8, 1.85, 0.9, "Відсутня валідація\nhostname / filename\n(немає allowlist)", fs=7.8)
    node(3.4, 1.8, 1.85, 0.9, "Виклик оболонки\nshell=True у\nsubprocess.check_output", fs=7.8)
    node(5.6, 1.8, 1.85, 0.9, "Підстановка {name}\nу render_template_string\n({{7*7}} -> RCE)", fs=7.8)
    node(7.9, 1.8, 1.85, 0.9, "Повернення сирого\nHTML у /welcome2\n(<script> XSS)", fs=7.8)
    node(10.1, 1.8, 1.85, 0.9, "Форматування SQL\nчерез % у /user/\n(' OR '1'='1)", fs=7.8)
    node(12.3, 1.8, 1.85, 0.9, "Запис \\n у /logs\nбез фільтрації\n(Log Injection)", fs=7.8)

    for lx, px in [(1.2, 2.3), (3.4, 2.3), (5.6, 6.75), (7.9, 6.75), (10.1, 11.2), (12.3, 11.2)]:
        ax.plot([px, lx], [3.45, 2.25], color="#7f8c8d", lw=1.2)

    plt.tight_layout()
    plt.savefig(OUT_DIR / "attack_tree.png", dpi=200, bbox_inches="tight")
    plt.close()


if __name__ == "__main__":
    draw_dfd()
    draw_attack_tree()
    print("Diagrams generated successfully.")
