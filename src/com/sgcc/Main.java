package com.sgcc;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;

import com.webservice.*;

import SM9.Interactive;



public class Main {

    public static void main(String[] args) {
    	
    	boolean runflag=true;
    	while (runflag) {
        	Util.println("【SM9接口测试】");
        	Util.println("	1、单元测试(1)");
        	Util.println("	2、交互测试(2)");
        	Util.println("	3、加密解密测试(3)");
        	Util.println("	4、密钥封装解封装测试(4)");
        	Util.println("	5、签名验签测试(5)");
        	Util.println("	6、密钥交换测试(6)");
        	Util.println("	7、随机测试(7)");
        	Util.println("	退出(Q\\q)");
        	Util.println("请选择：");
        	InputStreamReader is=new InputStreamReader(System.in);
        	BufferedReader bR=new BufferedReader(is);
        	String indata="";
        	try {
				indata=bR.readLine();
			} catch (IOException e) {
				// TODO Auto-generated catch block
				e.printStackTrace();
			}
        	Util.println("选择了："+indata);
        	switch (indata) {
			case "1": //单元测试
				
				int outflag=SM9.UnitTest.Uinterface(); //调用单元测试交互窗口
				//判断是直接退出还是继续，但单元测试交互窗口返回1，表示退出程序，其他值继续进行
				if (outflag==1) {
					return;
				}				
				break;
			case "2":
				outflag=SM9.Interactive.Uinterface(); //调用单元测试交互窗口
				//判断是直接退出还是继续，但单元测试交互窗口返回1，表示退出程序，其他值继续进行
				if (outflag==1) {
					return;
				}				
				break;
			case "3":
				SM9.encryptAnddecrypt.test();//调用单元测试交互窗口
				//判断是直接退出还是继续，但单元测试交互窗口返回1，表示退出程序，其他值继续进行			
				break;
			case "4":
				SM9.encapANDdecap.test();//调用单元测试交互窗口
				//判断是直接退出还是继续，但单元测试交互窗口返回1，表示退出程序，其他值继续进行			
				break;
			case "5":
				SM9.signAndverify.test();//调用单元测试交互窗口
				//判断是直接退出还是继续，但单元测试交互窗口返回1，表示退出程序，其他值继续进行			
				break;
			case "6":
				SM9.agreenment.test();//调用单元测试交互窗口
				//判断是直接退出还是继续，但单元测试交互窗口返回1，表示退出程序，其他值继续进行			
				break;
			case "7":
				SM9.RandomTest.test();
				//判断是直接退出还是继续，但单元测试交互窗口返回1，表示退出程序，其他值继续进行			
				break;
			case "Q":
			case "q":
				return;
				
			default:
				Util.println("输入错误请重新选择！");
				break;
			}
        	
		}

    	
    	
    	
    	

    	
    }
	
}
