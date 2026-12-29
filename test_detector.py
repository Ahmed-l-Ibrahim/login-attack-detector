from detector import find_attacks


def failed_login(time, user, ip):
    return f"Dec 27 {time} server sshd[1]: Failed password for {user} from {ip} port 50000 ssh2"


def found(lines):
    return [(kind, ip) for kind, ip, time in find_attacks(lines)]


def test_five_fast_failures_is_brute_force():
    lines = [failed_login(f"10:00:0{i}", "root", "203.0.113.5") for i in range(5)]
    assert found(lines) == [("brute force", "203.0.113.5")]


def test_four_fast_failures_is_fine():
    lines = [failed_login(f"10:00:0{i}", "root", "203.0.113.5") for i in range(4)]
    assert found(lines) == []


def test_slow_failures_by_one_user_are_fine():
    lines = [failed_login(f"10:{i}0:00", "omar", "192.0.2.44") for i in range(5)]
    assert found(lines) == []


def test_many_usernames_is_password_spraying():
    users = ["ahmed", "sara", "omar", "maya", "admin"]
    lines = [failed_login(f"11:3{i}:00", user, "203.0.113.80") for i, user in enumerate(users)]
    assert found(lines) == [("password spraying", "203.0.113.80")]


def test_fake_address_in_username_is_ignored():
    fake_user = "root from 1.2.3.4 port 1 ssh2"
    lines = [failed_login(f"10:00:0{i}", fake_user, "203.0.113.5") for i in range(5)]
    assert found(lines) == [("brute force", "203.0.113.5")]
    

def test_ten_slow_failures_is_slow_brute_force():
    lines = [failed_login(f"10:0{i}:00", "root", "203.0.113.7") for i in range(10)]
    assert found(lines) == [("slow brute force", "203.0.113.7")]