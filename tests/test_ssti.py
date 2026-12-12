def test_vulnerable_ssti_evaluates_arithmetic_only(client):
    response = client.get("/vuln/ssti?name={{7*7}}")
    assert response.status_code == 200
    assert response.get_data(as_text=True) == "Hello 49"

def test_fixed_ssti_treats_input_as_data(client):
    response = client.get("/fixed/ssti?name={{7*7}}")
    assert response.status_code == 200
    assert response.get_data(as_text=True) == "Hello {{7*7}}"
