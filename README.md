# wazuh-ai-agent

Lokalny agent AI do analizy alertów Wazuha z projektu [wazuh-gcp](https://github.com/iWieczor/wazuh-gcp).
Działa na komputerze z GPU (Ollama, qwen3:8b), pobiera alerty z indexera przez tunel IAP
i wysyła analizy na osobny kanał Slacka. Wyłączenie komputera nie wpływa na działanie Wazuha.