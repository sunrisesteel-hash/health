/**
 * ============================================================
 * GOOGLE APPS SCRIPT BRIDGE - HSE HEALTH (GOOGLE DRIVE)
 * Jalur folder: My Drive > Claudeflare > HSE > Health > Report Kesehatan
 * Deploy sebagai Web App: Execute as "Me", Who has access "Anyone"
 * ============================================================
 */

// Ganti dengan secret acak panjang dan samakan dengan env GAS_SECRET di Cloudflare Workers
const SHARED_SECRET = 'GANTI_DENGAN_SECRET_PANJANG_HSE_2026';
const FOLDER_PATH = ['Claudeflare', 'HSE', 'Health', 'Report Kesehatan'];

function doPost(e) {
  try {
    if (!e || !e.postData || !e.postData.contents) {
      return jsonResponse({ ok: false, error: 'Payload kosong' });
    }

    const payload = JSON.parse(e.postData.contents);

    // 1. Validasi token keamanan antar-server
    if (payload.secret !== SHARED_SECRET) {
      return jsonResponse({ ok: false, error: 'Unauthorized: Secret tidak valid' });
    }

    const action = payload.action || 'upload';

    // 2. Aksi Hapus File
    if (action === 'delete') {
      if (!payload.fileId) {
        return jsonResponse({ ok: false, error: 'fileId wajib diisi' });
      }
      const file = DriveApp.getFileById(payload.fileId);
      file.setTrashed(true);
      return jsonResponse({ ok: true, deletedId: payload.fileId });
    }

    // 3. Aksi Unggah File (Foto / PDF Hasil Lab)
    if (action === 'upload') {
      const { base64, filename, mimeType, folderName } = payload;
      if (!base64 || !filename) {
        return jsonResponse({ ok: false, error: 'base64 dan filename wajib diisi' });
      }

      const rootFolder = getOrCreateFolderPath(DriveApp.getRootFolder(), FOLDER_PATH);
      const targetFolder = folderName
        ? getOrCreateFolder(rootFolder, folderName)
        : rootFolder;

      // Bersihkan prefix data URL jika ada
      const cleanBase64 = base64.indexOf(',') > -1 ? base64.split(',')[1] : base64;
      const decodedBytes = Utilities.base64Decode(cleanBase64);
      const blob = Utilities.newBlob(
        decodedBytes,
        mimeType || 'application/octet-stream',
        filename
      );

      const file = targetFolder.createFile(blob);
      file.setSharing(DriveApp.Access.ANYONE_WITH_LINK, DriveApp.Permission.VIEW);

      const fileId = file.getId();
      return jsonResponse({
        ok: true,
        fileId: fileId,
        fileName: file.getName(),
        mimeType: file.getMimeType(),
        viewUrl: 'https://drive.google.com/file/d/' + fileId + '/view',
        directUrl: 'https://drive.google.com/uc?export=view&id=' + fileId
      });
    }

    return jsonResponse({ ok: false, error: 'Action tidak dikenali' });
  } catch (err) {
    return jsonResponse({ ok: false, error: String(err.message || err) });
  }
}

function getOrCreateFolderPath(startFolder, pathArray) {
  let current = startFolder;
  for (let i = 0; i < pathArray.length; i++) {
    current = getOrCreateFolder(current, pathArray[i]);
  }
  return current;
}

function getOrCreateFolder(parentFolder, folderName) {
  const folders = parentFolder.getFoldersByName(folderName);
  if (folders.hasNext()) {
    return folders.next();
  }
  return parentFolder.createFolder(folderName);
}

function jsonResponse(obj) {
  return ContentService.createTextOutput(JSON.stringify(obj))
    .setMimeType(ContentService.MimeType.JSON);
}