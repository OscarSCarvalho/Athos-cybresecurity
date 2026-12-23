package com.athos.lab;

import android.app.Activity;
import android.content.SharedPreferences;
import android.database.sqlite.SQLiteDatabase;
import android.os.Bundle;
import android.util.Log;
import android.webkit.WebView;

import java.security.MessageDigest;
import java.util.Random;

import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;

/** Tela principal PROPOSITALMENTE vulnerável (fixture de testes do Athos). */
public class MainActivity extends Activity {

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        WebView web = new WebView(this);
        web.getSettings().setJavaScriptEnabled(true);
        web.addJavascriptInterface(new Object(), "athos");
        web.loadUrl("http://lab.athos.local/inicio");
        setContentView(web);
    }

    void login(String user, String password) {
        Log.d("LabAthos", "login de " + user + " com senha " + password);
        SharedPreferences prefs = getSharedPreferences("sessao", MODE_PRIVATE);
        prefs.edit().putString("senha", password).apply();
    }

    String hash(String text) throws Exception {
        MessageDigest md = MessageDigest.getInstance("MD5");
        return new String(md.digest(text.getBytes("UTF-8")), "UTF-8");
    }

    byte[] encrypt(byte[] key, byte[] data) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"));
        return cipher.doFinal(data);
    }

    int resetToken() {
        return new Random().nextInt();
    }

    void findUser(SQLiteDatabase db, String name) {
        db.rawQuery("SELECT * FROM users WHERE name = '" + name + "'", null);
    }
}
