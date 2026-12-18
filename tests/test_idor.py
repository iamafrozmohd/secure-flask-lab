"""Session 4: prove one user can't read another user's notes (CWE-639)."""
from conftest import login, register


def logout(client):
    client.get("/logout")


def test_owner_can_read_own_note(client):
    register(client, "alice", "correct-horse")
    login(client, "alice", "correct-horse")
    client.post("/notes/new", data={"title": "secret", "body": "alice only"})
    resp = client.get("/notes/1")
    assert resp.status_code == 200
    assert b"alice only" in resp.data


def test_other_user_gets_404_on_someone_elses_note(client):
    register(client, "alice", "correct-horse")
    login(client, "alice", "correct-horse")
    client.post("/notes/new", data={"title": "secret", "body": "alice only"})
    logout(client)

    register(client, "mallory", "correct-horse")
    login(client, "mallory", "correct-horse")
    resp = client.get("/notes/1")
    assert resp.status_code == 404
    assert b"alice only" not in resp.data


def test_enumerating_ids_leaks_nothing(client):
    register(client, "alice", "correct-horse")
    login(client, "alice", "correct-horse")
    for i in range(5):
        client.post("/notes/new", data={"title": f"n{i}", "body": f"alice-secret-{i}"})
    logout(client)

    register(client, "mallory", "correct-horse")
    login(client, "mallory", "correct-horse")
    for note_id in range(1, 11):
        resp = client.get(f"/notes/{note_id}")
        assert resp.status_code == 404, note_id
        assert b"alice-secret" not in resp.data


def test_notes_list_only_shows_own_notes(client):
    register(client, "alice", "correct-horse")
    login(client, "alice", "correct-horse")
    client.post("/notes/new", data={"title": "alice-title", "body": "x"})
    logout(client)

    register(client, "mallory", "correct-horse")
    login(client, "mallory", "correct-horse")
    resp = client.get("/")
    assert b"alice-title" not in resp.data


def test_logged_out_user_is_redirected(client):
    resp = client.get("/notes/1")
    assert resp.status_code == 302
    assert "/login" in resp.headers["Location"]
