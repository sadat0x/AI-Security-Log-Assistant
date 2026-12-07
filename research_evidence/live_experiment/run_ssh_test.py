import paramiko

HOST = "127.0.0.1"
USERNAME = "sshtest"
WRONG_PASSWORD = "WrongTestPassword123!"

for attempt in range(1, 6):
    print(f"\nAttempt {attempt}/5")

    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

    try:
        client.connect(
            hostname=HOST,
            port=22,
            username=USERNAME,
            password=WRONG_PASSWORD,
            timeout=5,
            allow_agent=False,
            look_for_keys=False,
            banner_timeout=5,
            auth_timeout=5
        )
        print("Unexpected successful authentication")

    except paramiko.AuthenticationException:
        print("Expected result: authentication rejected")

    except Exception as error:
        print("Connection error:", error)

    finally:
        client.close()
