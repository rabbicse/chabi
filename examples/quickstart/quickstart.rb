# Chabi quick start in Ruby. Standard library only, no gems to install.
#
#   export CHABI_ADMIN_KEY=...   # the key Chabi was started with
#   ruby quickstart.rb
#
# It creates a tenant and an application, signs a user up and in, and asks
# Chabi who the access token belongs to. Every run uses new names, so you can
# run it as often as you like.

require "json"
require "net/http"
require "securerandom"

CHABI_URL = (ENV["CHABI_URL"].to_s.empty? ? "http://localhost:8080" : ENV["CHABI_URL"]).sub(%r{/+\z}, "")
ADMIN_KEY = ENV["CHABI_ADMIN_KEY"].to_s

def fail_with(message)
  warn "Error: #{message}"
  exit 1
end

# Sends one request. Chabi answers with JSON: {"data": ...} when it works,
# and {"error": {"code": ..., "message": ...}} when it does not.
def call(method, path, auth, body = nil)
  uri = URI(CHABI_URL + path)
  request = Net::HTTPGenericRequest.new(method, !body.nil?, true, uri)
  request["Authorization"] = auth
  request["Content-Type"] = "application/json"
  request.body = JSON.generate(body) if body
  begin
    response = Net::HTTP.start(uri.host, uri.port, use_ssl: uri.scheme == "https") { |http| http.request(request) }
  rescue SystemCallError, SocketError, IOError, Timeout::Error
    fail_with "Chabi is not reachable at #{CHABI_URL}. Is it running?"
  end
  answer = JSON.parse(response.body.to_s) rescue {}
  unless response.is_a?(Net::HTTPSuccess)
    error = answer["error"] || {}
    fail_with "#{method} #{path} failed (HTTP #{response.code}): " \
              "#{error["code"] || "unknown_error"}: #{error["message"]}"
  end
  answer["data"]
end

fail_with "CHABI_ADMIN_KEY is not set. Set it to the admin key you started Chabi with." if ADMIN_KEY.empty?

# A short random suffix keeps names unique, so reruns never clash.
suffix = SecureRandom.hex(3)
admin = "Bearer #{ADMIN_KEY}"

# Step 1. As the administrator, create a tenant (an isolated set of users) and
# an application in it. A "confidential" application runs on a server and has
# a secret; your backend would keep these values in its configuration.
tenant = call("POST", "/api/v1/tenants", admin, slug: "quickstart-#{suffix}", name: "Quick start #{suffix}")
app = call("POST", "/api/v1/tenants/#{tenant["id"]}/applications", admin, name: "quickstart-app", type: "confidential")
puts %(1. Created tenant "quickstart-#{suffix}" and application #{app["client_id"]})

# The application proves who it is with its client ID and secret (HTTP Basic).
client = "Basic " + ["#{app["client_id"]}:#{app["client_secret"]}"].pack("m0")

# Step 2. Sign a user up: the request your own sign-up form would send.
email = "ada-#{suffix}@example.com"
creds = { email: email, password: "purple otter lamp 42" }
call("POST", "/api/v1/auth/register", client, creds)
puts "2. Signed up #{email}"

# Step 3. Sign in with the same email and password. Chabi returns an access
# token: a short-lived, signed proof of who the user is.
token = call("POST", "/api/v1/auth/login", client, creds)["access_token"]
puts "3. Signed in and got an access token (#{token[0, 8]}..., #{token.length} characters)"

# Step 4. Use the token like your app would, and ask Chabi whose it is.
me = call("GET", "/api/v1/users/me", "Bearer #{token}")
puts "4. The token belongs to #{me["email"]} (status: #{me["status"]})"

# Step 5. Done.
puts <<~NEXT
  5. Chabi works! Next:
     - Full examples in your language: https://github.com/rabbicse/chabi/tree/master/examples
     - Check tokens in your own API:   https://github.com/rabbicse/chabi#protecting-your-api
     - The full getting-started guide: https://github.com/rabbicse/chabi/blob/master/docs/getting-started.md
NEXT
