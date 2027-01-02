"""Ubuntu namespace checks. Host interfaces are never changed."""
import subprocess, os, time, stat, json, sys, shutil, re
from pathlib import Path
from review import need,Stop
PATH="/usr/sbin:/usr/bin:/sbin:/bin"
def env(home):
    return {"PATH":PATH,"LC_ALL":"C","HOME":str(home),"TMPDIR":str(home),"PYTHONDONTWRITEBYTECODE":"1"}


def namespace(kind):
    return os.readlink("/proc/self/ns/"+kind)


def inside_network(old_net,old_user,host_uid,host_gid):
    need(namespace("net")!=old_net and namespace("user")!=old_user,
         "Private user and network namespaces were not established. No interface changed.")
    need(os.geteuid()==0 and int(host_uid)>0 and int(host_gid)>0,"Unexpected local user mapping.")
    for field,host_id in (("uid",host_uid),("gid",host_gid)):
        values=Path("/proc/self/"+field+"_map").read_text().split()
        need(values==["0",str(host_id),"1"],"Unexpected namespace mapping. Nothing launched.")


def ip_tool(args):
    ip=shutil.which("ip",path=PATH)
    need(ip,"Ubuntu iproute2 is unavailable. No host network change.")
    result=subprocess.run([ip,*args],env=env(Path.cwd()),stdin=subprocess.DEVNULL,
                          capture_output=True,timeout=10)
    need(result.returncode==0,"Ubuntu could not initialize isolated loopback. No host network change.")
    return result.stdout


def loopback(activate=False):
    status=json.loads(ip_tool(["-j","address","show"]))
    need(len(status)==1 and status[0]["ifname"]=="lo" and "LOOPBACK" in status[0]["flags"],
         "Expected only an isolated loopback interface.")
    if activate:
        # This runs only inside a distinct, verified, temporary network namespace.
        ip_tool(["link","set","dev","lo","up"])
        return loopback()
    need("UP" in status[0]["flags"] and any(
        r.get("family")=="inet" and r.get("local")=="127.0.0.1" for r in status[0]["addr_info"]),
        "Isolated loopback is not ready.")


