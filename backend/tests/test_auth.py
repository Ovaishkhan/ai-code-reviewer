from conftest import register


def test_register_and_login(client):  # TC-01, TC-03
    register(client, "alice@example.com", "password123")
    r = client.post("/api/auth/login", json={"email": "ALICE@example.com", "password": "password123"})
    assert r.status_code == 200
    token = r.json()["access_token"]
    me = client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me.json()["email"] == "alice@example.com"
    assert me.json()["role"] == "developer"


def test_register_existing_email(client):  # TC-02
    register(client, "bob@example.com")
    r = client.post("/api/auth/register", json={"name": "B", "email": "bob@example.com", "password": "password123"})
    assert r.status_code == 409


def test_login_wrong_password(client):  # TC-04
    register(client, "carol@example.com", "password123")
    r = client.post("/api/auth/login", json={"email": "carol@example.com", "password": "wrong-password"})
    assert r.status_code == 401


def test_validation(client):
    r = client.post("/api/auth/register", json={"name": "X", "email": "not-an-email", "password": "password123"})
    assert r.status_code == 422
    r = client.post("/api/auth/register", json={"name": "X", "email": "short@example.com", "password": "123"})
    assert r.status_code == 422


def test_requires_login(client):
    assert client.get("/api/projects").status_code == 401
    assert client.get("/api/projects", headers={"Authorization": "Bearer junk"}).status_code == 401


def test_admin_access_control(client):  # TC-12
    dev = register(client)
    assert client.get("/api/admin/users", headers=dev).status_code == 403
    admin = register(client, "admin@example.com")
    r = client.get("/api/admin/users", headers=admin)
    assert r.status_code == 200
    assert any(u["email"] == "admin@example.com" and u["role"] == "admin" for u in r.json())
    assert client.get("/api/admin/audit-logs", headers=admin).status_code == 200
