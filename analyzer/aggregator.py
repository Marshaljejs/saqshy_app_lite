class Aggregator:
    def __init__(self):
        self.attack_stats = {}

    def add_alert(self, threat_type):
        if not threat_type:
            return

        if threat_type in self.attack_stats:
            self.attack_stats[threat_type] += 1
        else:
            self.attack_stats[threat_type] = 1

    def get_stats(self):
        return self.attack_stats.copy()

    def get_total_attacks(self):
        return sum(self.attack_stats.values())

    def clear_stats(self):
        self.attack_stats.clear()

    def print_report(self):
        print("\n====== СТАТИСТИКА ======")

        if not self.attack_stats:
            print("Ешқандай шабуыл тіркелмеді")
        else:
            for attack, count in self.attack_stats.items():
                print(f"{attack}: {count} рет")

            print(f"\nЖалпы: {self.get_total_attacks()}")

        print("==================================\n")