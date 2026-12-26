# Isolated GRC check through the root Compose file

From the repository root on Linux, with Bash, Python 3 and Docker Compose:

1. Run `bash grc/setup-demo.sh --check-platform`. This renders the combined
   configuration including Blue, SOC and integration. It prints only validation
   results and does not start containers.
2. After all checks pass, run `bash grc/setup-demo.sh --platform`. Only GRC
   and its local model server are requested. Allow disk space and internet
   access for a separate image and model download. Avoid concurrent inference
   on small hosts.
3. Open http://127.0.0.1:8877/ on the Docker host. On another computer use an
   SSH tunnel to the Docker host's loopback port 8877. For a new installation
   use that project's credentials from ~/.grc-platform/tokens.txt. Keep these
   private. The Red and Blue service tokens are in ~/.grc-platform/service-tokens.txt;
   findings and incidents without one get 401. The model probe checks availability,
   not response quality.
4. Run `bash grc/setup-demo.sh --stop-platform` to stop these two services
   without deleting volumes. Use --platform to start them again.

The project and default network are pandemonium-grc-test. The standalone grc
project, its accounts and its data stay separate. Both use the same internal
GRC port 8765. This mode uses the standard demo inventory and does not activate
the team draft. It does not verify live traffic between teams. Running plain
docker compose without these settings still selects the original root stack.
