package SM9;

import com.sun.jna.Library;
import com.sun.jna.Native;
import com.sun.jna.Pointer;
import com.sun.jna.ptr.IntByReference;

public interface CLibrary  extends Library {
	CLibrary SM9 =(CLibrary) Native.loadLibrary("sg_algo", CLibrary.class);
	//生成SM9签名主密钥对
	public int sg_genkey_s(Pointer pubs,IntByReference pubslen,Pointer ks,IntByReference kslen);
	//生成SM9加解密主密钥对
	public int sg_genkey_e(Pointer pube,IntByReference pubelen,Pointer ke,IntByReference kelen);
	//生成SM9用户签名私钥
	public int sg_userkeygen_s(byte[] id,int idlen, byte hid,byte[] ks,int kslen,Pointer ds,IntByReference dslen);
	//生成SM9用户解密私钥
	public int sg_userkeygen_e(byte[] id,int idlen, byte hid,byte[] ke,int kelen,Pointer de,IntByReference delen);
	//SM9数据签名
	public int sg_sign(byte[] ks,int kslen,byte[] ds,int dslen,byte[] msg,int msglen,Pointer signdata,IntByReference signdatalen);
	//SM9数据验签
	public int sg_verify(byte[] id,int idlen,byte[] pubs,int pubslen,byte[] msg,int msglen,byte[] signdata,int signdatalen);
	//SM9数据加密
	public int sg_encrypt(byte[] id,int idlen,byte[] pube,int pubelen,byte[] data,int datalen,int enmode,Pointer cipher,IntByReference cipherlen);
	//SM9数据解密
	public int sg_decrypt(byte[] id,int idlen,byte[] de,int delen,byte[] cipher,int cipherlen,int demode,Pointer plain,IntByReference plainlen);
	//SM9密钥封装
	public int sg_encap(byte[] id,int idlen,byte[] pube,int pubelen,Pointer key,IntByReference keylen,Pointer cipher,IntByReference cipherlen);
	//SM9密钥解封装
	public int sg_decap(byte[] id,int idlen,byte[] de,int delen,byte[] cipher,int cipherlen,Pointer key,IntByReference keylen);
	//SM9密钥交换初始化
	public int sg_agreenment_init(byte[] othid,int othidlen,byte[] pube,int pubelen,Pointer r,IntByReference rlen,Pointer R,IntByReference Rlen);
	//SM9计算共享密钥
	public int sg_agreenment(byte[] pubs,int pubslen,int role,byte[] myid,int myidlen,byte[] de,int delen,byte[] myr,int myrlen,byte[] myR,int myRlen,byte[] othid,int othidlen,byte[] othR,int othRlen,Pointer SK,IntByReference SKlen,Pointer myS,IntByReference mySlen,Pointer othS,IntByReference othSlen);
}
