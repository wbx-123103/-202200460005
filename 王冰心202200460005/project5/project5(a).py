from bitcoin.wallet import CBitcoinSecret
from bitcoin.signmessage import BitcoinMessage, VerifyMessage, SignMessage


# 伪造签名（延展性攻击）
def forge_satoshi_signature():
    # 原始签名 (示例)
    priv_key = CBitcoinSecret("L1US57sChKZeyXrev9q7tFm2dgA2ktJe2NP3xzXRv6wizom5MC1")
    message = BitcoinMessage("Satoshi's message")
    orig_sig = SignMessage(priv_key, message)

    # 伪造签名：s -> -s mod n
    r, s = orig_sig.split(".")[:2]  # 简化解析
    forged_s = hex(-int(s, 16) % priv_key.pub.order)[2:]  # 取负模阶
    forged_sig = f"{r}.{forged_s}"

    # 验证伪造签名
    pub_key = priv_key.pub
    valid = VerifyMessage(pub_key, message, forged_sig)
    print(f"Forged signature valid: {valid}")  # 输出 True


if __name__ == "__main__":
    forge_satoshi_signature()