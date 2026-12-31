# Run as root in the guest that becomes the image (viewer.rs): Debian's own cloud image the first time, the image itself when it is
# renewed. All packages come from Debian's signed archive. $own_script: the one of the computer's language, when it is not Latin.
set -eu
export DEBIAN_FRONTEND=noninteractive LC_ALL=C
if command -v cloud-init >/dev/null; then cloud-init status --wait >/dev/null || true; fi
# what is only needed now stays out of the image
for d in /var/cache/apt/archives /var/lib/apt/lists; do mkdir -p $d; mount -t tmpfs -o size=75% tmpfs $d; done
# (without it a part of the archive that does not answer is no error, and its updates would be missing for a month)
apt-get -q update --error-on=any >/dev/null
apt-get -qy full-upgrade >/dev/null
# (evince PDF, PostScript, DjVu; ristretto pictures; mpv films; LibreOffice documents; mousepad text; for a harmless copy poppler-utils draws
# a PDF's pages, poppler-data has the letters of East Asian ones, tesseract reads their words, and unzip looks into a document)
apt-get -qy install --no-install-recommends waypipe file shared-mime-info dbus-user-session adwaita-icon-theme \
	evince poppler-utils poppler-data unzip tesseract-ocr tesseract-ocr-script-latn ${own_script:+tesseract-ocr-script-$own_script} \
	ristretto webp-pixbuf-loader heif-gdk-pixbuf librsvg2-common mpv mousepad \
	libreoffice-writer libreoffice-calc libreoffice-impress libreoffice-math libreoffice-gtk3 \
	fonts-dejavu-core fonts-liberation fonts-crosextra-carlito fonts-crosextra-caladea fonts-noto-core \
	fonts-noto-color-emoji fonts-noto-cjk >/dev/null
for p in cloud-init cloud-guest-utils cloud-initramfs-growroot unattended-upgrades apt-listchanges vim vim-tiny vim-runtime vim-common; do
	if dpkg-query -W "$p" >/dev/null 2>&1; then apt-get -qy purge "$p" >/dev/null; fi
done
apt-get -qy autoremove --purge >/dev/null
