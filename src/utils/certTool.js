import { ElMessage } from 'element-plus'

const certTool = {
    getAlg(form){
        const { alg } = form;
        const algorithmType = alg.substring(0, 3);
        return {
            algorithmType : algorithmType,
            algorithmParam : algorithmType === "RSA" ? parseInt(alg.substring(4)) : alg.substring(4),
        }
    },
    getSubject(form){
        const { commonName,organization,organizationUint,country,state,locality,street } = form
        const x509Name = X509.X509Name(commonName);
        const _params = [
            { id:'CN', value:commonName },
            { id:'O', value:organization },
            { id:'OU', value:organizationUint },
            { id:'C', value:country },
            { id:'St', value:state },
            { id:'L', value:locality },
            { id:'Street', value:street}
        ]
        _params.forEach(node => node.value && x509Name.setKey(node.id, node.value))
        return x509Name;
    },
    getSubjectAltNames(form){
        const { subjectAltNames } = form
        if(!subjectAltNames) return null;
        const lines = linesOf(subjectAltNames);
        if(lines.length === 0) return null;
        return X509.SubjectAltNames(lines)
    },
    /**
     * 生成密钥对
     * @param {String} alg 签名算法、签名长度
     * @return {String} 公钥、私钥
    */
    async generateKeyPair(form){
        const alg = this.getAlg(form);
        const response = await X509.keypair(alg.algorithmType, alg.algorithmParam);
        console.log(response);
        return response
    },
    /**
     * 生成CSR
     * @param {String} alg 签名算法、签名长度
     * @return {String} 公钥、私钥
    */
    async generateCsr(form){
        const alg = this.getAlg(form);
        const subject = this.getSubject(form);
        const subjectAltNames = this.getSubjectAltNames(form);
        const response = await X509.csr(alg.algorithmType, alg.algorithmParam, subject, subjectAltNames);
        return response;
    },
    // 自签名证书
    async generateSelfSign(form){
        const alg = this.getAlg(form);
        const subject = this.getSubject(form);
        const subjectAltNames = this.getSubjectAltNames(form);
        const days = parseInt(form.days)
        const cer = X509.X509CertificateInfo(subject, subjectAltNames).isCa(form.signAsCA).days(days)
        const keyUsage = form.keyUsage.reduce((value, nodeValue) => {
            return value | X509.KeyUsage[nodeValue];
        } , 0)
        if(cer.isCa() && (keyUsage & X509.KeyUsage['KeyCertSign']) === 0){
            ElMessage({
                message: 'When signing as a CA, KeyUsage must check KeyCertSign',
                type: 'warning',
            })
            return;
        }
        if(keyUsage > 0) cer.keyUsage(keyUsage)
        const extendedKeyUsages = form.extendedKeyUsage.map(nodeValue => X509.ExtendKeyUsages[nodeValue])
        if(extendedKeyUsages.length > 0) cer.extendedKeyUsage(extendedKeyUsages)
        const response = await X509.selfSignedCertificate(alg.algorithmType, alg.algorithmParam, cer);
        return response;
    },
    // 自签名证书(使用CSR)
    async generateSelfSignCsr(form,certificateSigning,generatedPrivateKey){
        const subject = this.getSubject(form);
        const subjectAltNames = this.getSubjectAltNames(form);
        const days = parseInt(form.days)
        const cer = X509.X509CertificateInfo(subject, subjectAltNames).isCa(form.signAsCA).days(days)
        const keyUsage = form.keyUsage.reduce((value, nodeValue) => {
            return value | X509.KeyUsage[nodeValue];
        } , 0)
        if(cer.isCa() && (keyUsage & X509.KeyUsage['KeyCertSign']) === 0){
            ElMessage({
                message: 'When signing as a CA, KeyUsage must check KeyCertSign',
                type: 'warning',
            })
            return;
        }
        if(keyUsage > 0) cer.keyUsage(keyUsage)
        const extendedKeyUsages = form.extendedKeyUsage.map(nodeValue => X509.ExtendKeyUsages[nodeValue])
        if(extendedKeyUsages.length > 0) cer.extendedKeyUsage(extendedKeyUsages)
        const response = await X509.selfSignedCertificateWithCSR(certificateSigning, generatedPrivateKey, cer);
        return response;
    },
    // 自签证书
    async sign(form){
        const days = parseInt(form.days)
        const destinationInfo = X509.X509CertificateInfo().isCa(form.signAsCA).days(days)
        const keyUsage = form.keyUsage.reduce((value, nodeValue) => {
            return value | X509.KeyUsage[nodeValue];
        } , 0)
        if(destinationInfo.isCa() && (keyUsage & X509.KeyUsage['KeyCertSign']) === 0){
            ElMessage({
                message: "When signing as a CA, KeyUsage must check KeyCertSign",
                type: 'warning',
            })
            return;
        }
        if(keyUsage > 0) destinationInfo.keyUsage(keyUsage)
        const extendedKeyUsages = form.extendedKeyUsage.map(nodeValue => X509.ExtendKeyUsages[nodeValue])
        if(extendedKeyUsages.length > 0) destinationInfo.extendedKeyUsage(extendedKeyUsages)
        const response = await X509.issue(form.csr, destinationInfo, form.certCA, form.privateKeyCA)
        return response;
    },
    // 公钥签发证书
    async publicSign(form){
        const subject = this.getSubject(form);
        const subjectAltNames = this.getSubjectAltNames(form);
        const days = parseInt(form.days)
        const destinationInfo = X509.X509CertificateInfo(subject, subjectAltNames).isCa(form.signAsCA).days(days)
        const keyUsage = form.keyUsage.reduce((value, nodeValue) => {
            return value | X509.KeyUsage[nodeValue];
        } , 0)
        if(destinationInfo.isCa() && (keyUsage & X509.KeyUsage['KeyCertSign']) === 0){
            ElMessage({
                message: "When signing as a CA, KeyUsage must check KeyCertSign",
                type: 'warning',
            })
            return;
        }
        if(keyUsage > 0) destinationInfo.keyUsage(keyUsage)
        const extendedKeyUsages = form.extendedKeyUsage.map(nodeValue => X509.ExtendKeyUsages[nodeValue])
        if(extendedKeyUsages.length > 0) destinationInfo.extendedKeyUsage(extendedKeyUsages)
        const response = await X509.issue(form.publicKey, destinationInfo, form.certCA, form.privateKeyCA)
        return response
    }
}
export default certTool;