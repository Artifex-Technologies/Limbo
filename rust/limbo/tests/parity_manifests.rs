//! testdata/parity/manifests.json: manifest parsing, the libvirt XML, the firewall rules, the seeds (cloud-init with and
//! without the guest's host key, a Windows guest's answer file and keys) and the UFW rules,
//! as the Go code makes them.

mod common;
use common::{fixture, s, Diffs};
use limbo::{gojson, hostfw, manifest, policy, provision, virt};

/// What LIM-53 put before Go's first-logon script.
const END_OF_SIGN_IN: &str = r"# the automatic sign-in was for this script alone: off for good, and its password out of the registry, before anything that
# takes long or may be cut off (LIM-53)
$logon = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
Set-ItemProperty -Path $logon -Name AutoAdminLogon -Value '0'
Remove-ItemProperty -Path $logon -Name DefaultPassword, AutoLogonCount -ErrorAction SilentlyContinue

";

fn errtext<T>(r: &Result<T, String>) -> String {
    match r {
        Ok(_) => String::new(),
        Err(e) => e.clone(),
    }
}

#[test]
fn manifests_virt_policy_provision_match_go() {
    let mut d = Diffs { reworded: true, ..Default::default() };
    for c in fixture("manifests") {
        match c["fn"].as_str().unwrap_or("") {
            "manifest.Parse" => {
                let doc = s(&c["in"]);
                let r = manifest::parse(doc.as_bytes());
                d.eq(&format!("parse error of {doc}"), &errtext(&r), &s(&c["out"]["error"]));
                if let Ok(m) = &r {
                    d.eq(&format!("parsed {doc}"), &gojson::indent(&m.json(), "  "), &s(&c["out"]["manifest"]));
                }
            }
            "derived" => {
                let doc = s(&c["in"]["manifest"]);
                let mut m = manifest::parse(doc.as_bytes()).expect("parsed in Go");
                m.subnet = c["in"]["subnet"].as_i64().unwrap_or(0);
                let o = &c["out"];
                let dom = virt::domain_xml(&m, &format!("/var/lib/limbo/state/{}", virt::disk_name(&m)));
                d.eq(&format!("domain {doc}"), &common::in_sockets(&dom.clone().unwrap_or_default()), &s(&o["domain"]));
                d.eq("domain error", &errtext(&dom), &s(&o["domain_error"]));
                d.eq(&format!("network {doc}"), &virt::network_xml(&m), &s(&o["network"]));
                let a = virt::addr(&m);
                d.eq("gateway", &virt::ip4(a.gateway), &s(&o["gateway"]));
                d.eq("guest", &virt::ip4(a.guest), &s(&o["guest"]));
                d.eq("mac", &a.mac, &s(&o["mac"]));
                let n = policy::nft(&m);
                d.eq(&format!("nft {doc}"), &n.clone().unwrap_or_default(), &s(&o["nft"]));
                d.eq("nft error", &errtext(&n), &s(&o["nft_error"]));
                let r = policy::nft_restrict(&m);
                d.eq("restrict", &r.clone().unwrap_or_default(), &s(&o["restrict"]));
                d.eq("restrict error", &errtext(&r), &s(&o["restrict_error"]));
                let l = policy::nft_release(&m);
                d.eq("release", &l.clone().unwrap_or_default(), &s(&o["release"]));
                d.eq("release error", &errtext(&l), &s(&o["release_error"]));
                let seed = provision::build(&m);
                match &seed {
                    Ok(sd) => {
                        d.eq(&format!("user-data {doc}"), &sd.user_data, &s(&o["user_data"]));
                        d.eq("meta-data", &sd.meta_data, &s(&o["meta_data"]));
                        d.eq("seed error", "", &s(&o["seed_error"]));
                    }
                    Err(e) => d.eq(&format!("seed error {doc}"), e, &s(&o["seed_error"])),
                }
                d.eq("table", &policy::table_name(&m), &s(&o["table"]));
                let names = [virt::domain_name(&m), virt::network_name(&m), virt::bridge_name(&m), virt::tap_name(&m), virt::disk_name(&m)];
                let want: Vec<String> = o["names"].as_array().unwrap().iter().map(s).collect();
                d.eq("names", &names.join(","), &want.join(","));
            }
            "virt.DomainXML" => {
                let m = manifest::parse(s(&c["in"]).as_bytes()).expect("parsed in Go");
                let dom = virt::domain_xml(&m, "/s/win.overlay.qcow2").unwrap_or_default();
                d.eq("windows domain", &common::in_sockets(&dom), &s(&c["out"]));
            }
            "hostfw" => {
                let b = s(&c["in"]);
                let j = |mut v: Vec<Vec<String>>| {
                    v.retain(|r| !common::lets_the_address_out(&r.join(" ")));
                    serde_json::to_string(&v).unwrap()
                };
                d.eq("ufw open", &j(hostfw::ufw_open(&b)), &serde_json::to_string(&c["out"]["open"]).unwrap());
                d.eq("ufw close", &j(hostfw::ufw_close(&b)), &serde_json::to_string(&c["out"]["close"]).unwrap());
            }
            "seed.linux" | "seed.windows" => {
                let i = &c["in"];
                let doc = s(&i["manifest"]);
                let m = manifest::parse(doc.as_bytes()).expect("parsed in Go");
                let hk: Option<(Vec<u8>, Vec<u8>)> =
                    i["key"].as_object().map(|k| (s(&k["Private"]).into_bytes(), s(&k["Public"]).into_bytes()));
                let o = &c["out"];
                if c["fn"] == "seed.linux" {
                    let r = provision::build_with_host_key(&m, hk.as_ref().map(|(p, u)| (p.as_slice(), u.as_slice())));
                    d.eq(&format!("seed error {doc} {:?}", i["key"]), &errtext(&r), &s(&o["error"]));
                    if let Ok(sd) = r {
                        d.eq("seed user-data", &sd.user_data, &s(&o["user_data"]));
                        d.eq("seed meta-data", &sd.meta_data, &s(&o["meta_data"]));
                    }
                } else {
                    let op = &i["opts"];
                    // Go named an image of the ISO in every answer file: the first, or one that nothing could ask for
                    if op["ImageIndex"].as_i64().unwrap_or(0) > 1 {
                        continue;
                    }
                    let opts = provision::WindowsOptions { password: s(&op["Password"]), product_key: s(&op["ProductKey"]), host_key: hk };
                    let r = provision::build_windows(&m, &opts);
                    let what = format!("windows seed {doc} {op}");
                    d.eq(&format!("{what} error"), &errtext(&r), &s(&o["error"]));
                    let got: std::collections::BTreeMap<String, String> =
                        r.unwrap_or_default().into_iter().map(|(k, v)| (k, String::from_utf8(v).unwrap())).collect();
                    let mut want: std::collections::BTreeMap<String, String> =
                        o["files"].as_object().map(|f| f.iter().map(|(k, v)| (k.clone(), s(v))).collect()).unwrap_or_default();
                    // LIM-50: with a key it is the key that chooses
                    if let Some(a) = want.get_mut("autounattend.xml").filter(|_| !opts.product_key.is_empty()) {
                        let (from, end) = (a.find("          <InstallFrom>").unwrap(), "</InstallFrom>\n");
                        let to = a.find(end).unwrap() + end.len();
                        a.replace_range(from..to, "");
                    }
                    // LIM-53: without a key an empty one, so Setup does not stop to ask; and the script first ends the automatic sign-in
                    if let Some(a) = want.get_mut("autounattend.xml").filter(|_| opts.product_key.is_empty()) {
                        let eula = "        <AcceptEula>true</AcceptEula>\n";
                        let empty = "        <ProductKey>\n          <Key></Key>\n          <WillShowUI>OnError</WillShowUI>\n        </ProductKey>\n";
                        *a = a.replacen(eula, &format!("{eula}{empty}"), 1);
                    }
                    if let Some(a) = want.get_mut(provision::SETUP_SCRIPT) {
                        a.insert_str(0, &END_OF_SIGN_IN.replace('\n', "\r\n"));
                    }
                    d.eq(&format!("{what} files"), &format!("{got:#?}"), &format!("{want:#?}"));
                }
            }
            other => panic!("unknown case {other}"),
        }
    }
    d.done("manifests");
}
