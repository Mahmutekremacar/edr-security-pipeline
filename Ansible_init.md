---

# 🚀 Infrastructure Automation Manual: EDR Agent Deployment

**Architecture Overview:**
This setup uses an Ubuntu Server as an **Ansible Control Node** to automatically pull Python EDR agent code from a private GitLab repository and deploy it to multiple **Windows Client VMs** over the network. It is configured to run automatically every hour via a cron job, ensuring all Windows machines are always running the latest version of the code.

---

## Phase 1: Prepare the Windows Target VMs

Before Ansible can talk to the Windows machines, they must be placed on the correct network bridge and configured to accept remote commands.

### 1. Network Configuration

In Proxmox, ensure every Windows VM and your Ubuntu Server are mapped to the same virtual bridge (e.g., **`vmbr1`**).

### 2. Enable WinRM & Set Credentials

Log into each Windows VM, open **PowerShell as Administrator**, and run the following commands.

*Note: This lab uses the requested standard credentials (`Administrator` / `user`).*

```powershell
# 1. Enable the WinRM service to allow Ansible connections
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; $url = "https://raw.githubusercontent.com/ansible/ansible-documentation/devel/examples/scripts/ConfigureRemotingForAnsible.ps1"; Invoke-Expression ((New-Object System.Net.WebClient).DownloadString($url))

# 2. Set the Administrator password to 'user'
net user Administrator user

# 3. Activate the built-in Administrator account so network logins are permitted
net user Administrator /active:yes

```

*After running this, use `ipconfig` to note down the IPv4 address of each Windows VM.*

---

## Phase 2: Ubuntu Control Node Setup

Log into your Ubuntu Server as `root` (or use `sudo su`).

### 1. Install Dependencies

```bash
apt update && apt install python3-winrm ansible git -y

```

### 2. Create the Project Workspace

```bash
mkdir -p /root/edr-automation
cd /root/edr-automation

```

### 3. Create the Inventory File (`inventory.ini`)

This file tells Ansible where your Windows machines are and how to log into them.

```bash
nano inventory.ini

```

Paste the following, replacing the IP addresses with your actual Windows VM IPs:

```ini
[windows]
192.168.100.84
192.168.100.88
192.168.100.162

[windows:vars]
ansible_user=Administrator
ansible_password=user
ansible_connection=winrm
ansible_winrm_server_cert_validation=ignore

```

---

## Phase 3: The Deployment Playbook

This is the brain of the operation. It authenticates with GitLab, downloads a specific branch of your code, and copies the necessary application folders to the Windows machines.

```bash
nano deploy_agent.yml

```

Paste the following YAML code.

**⚠️ FOR OTHER USERS:** Pay close attention to the `vars` section and the `version:` line under the Git task. This is where you customize the deployment for your specific repository and branch.

```yaml
---
- name: Fetch and Deploy EDR Python Agent from GitLab
  hosts: all
  gather_facts: false

  vars:
    # 1. Generate a "Deploy Token" in GitLab (Settings -> Repository -> Deploy Tokens)
    gitlab_user: "YOUR_DEPLOY_TOKEN_USERNAME"
    gitlab_token: "YOUR_DEPLOY_TOKEN_STRING"
    # 2. Add your repo URL (Do NOT include https:// at the beginning!)
    gitlab_repo_url: "git.fiw.thws.de/k60644/swprojekt.git" 

  tasks:
    - name: Pull latest agent code from GitLab Private Repository
      delegate_to: localhost
      ansible.builtin.git:
        repo: "https://{{ gitlab_user | urlencode }}:{{ gitlab_token | urlencode }}@{{ gitlab_repo_url }}"
        dest: /root/edr-automation/downloads/
        # 3. CHANGE THE BRANCH HERE! (e.g., main, dev, detection-protocol-analysis)
        version: detection-protocol-analysis
        force: yes 
      run_once: true

    - name: Create the EDR Agent directory on Windows
      ansible.windows.win_file:
        path: C:\EDR_Agent
        state: directory

    - name: Copy the entire EDR agent backend to Windows
      ansible.windows.win_copy:
        # 4. Ensure this path perfectly matches your repository's internal folder structure!
        src: /root/edr-automation/downloads/src/backend/app/
        dest: C:\EDR_Agent\

```

### To run this manually at any time:

```bash
ansible-playbook -i inventory.ini deploy_agent.yml

```

---

## Phase 4: Continuous Deployment (Cron Job)

To ensure the Windows machines always have the absolute newest code from your Git branch, we schedule the playbook to run automatically in the background every single hour.

1. Open the cron editor:
```bash
crontab -e

```


2. Paste this exact string at the very bottom of the file:
```bash
0 * * * * cd /root/edr-automation && /usr/bin/ansible-playbook -i inventory.ini deploy_agent.yml >> /var/log/edr-deployment.log 2>&1

```


3. Save and exit.

**How to check if the automation is working:**
Whenever you want to see the results of the background hourly updates, simply view the log file:

```bash
cat /var/log/edr-deployment.log

```



Here is the specific section you can add directly to the end of your manual. It clearly explains exactly how you or your teammates can switch the deployment to pull from a different Git branch whenever needed!

---

# 🔀 Appendix: How to Change the Deployment Branch


### Step 1: Open the Playbook

Log into your Ubuntu Control Node as `root` and open the deployment file:

```bash
nano /root/edr-automation/deploy_agent.yml

```

### Step 2: Locate the Branch Variable

Scroll down to the `tasks:` section and look for the `ansible.builtin.git` block. Find the line that says **`version:`**.

```yaml
    - name: Pull latest agent code from GitLab Private Repository
      delegate_to: localhost
      ansible.builtin.git:
        repo: "https://{{ gitlab_user | urlencode }}:{{ gitlab_token | urlencode }}@{{ gitlab_repo_url }}"
        dest: /root/edr-automation/downloads/
        version: detection-protocol-analysis  # <-- THIS IS THE LINE!
        force: yes 

```

### Step 3: Update the Branch Name

Delete the old branch name and type the exact name of the new branch you want to deploy.
*Example: Changing it to `main`.*

```yaml
        version: main

```

### Step 4: Save and Exit

* Press `Ctrl + O` then `Enter` to save.
* Press `Ctrl + X` to exit the editor.

### Step 5: (Optional) Force an Immediate Update

You can wait until the top of the next hour for the Cron job to pull the new branch automatically, or you can force the deployment immediately to verify it works:

```bash
cd /root/edr-automation && ansible-playbook -i inventory.ini deploy_agent.yml

```

*Note: As long as the `force: yes` line remains in your playbook, Ansible will automatically overwrite the old downloaded code on your Ubuntu server with the fresh code from the new branch!*

---