import * as CryptoJS from 'crypto-js';
import type {
    IExecuteFunctions,
    INodeExecutionData,
    INodeType,
    INodeTypeDescription,
} from 'n8n-workflow';
import { NodeConnectionType, NodeOperationError } from 'n8n-workflow';

export class AesDecode implements INodeType {
    description: INodeTypeDescription = {
        displayName: 'AES Decode',
        name: 'aesDecode',
        group: ['transform'],
        version: 1,
        description: 'Decrypt AES-ECB/PKCS7 with given code and data',
        defaults: {
            name: 'AES Decode',
        },
        inputs: [NodeConnectionType.Main],
        outputs: [NodeConnectionType.Main],
        usableAsTool: true,
        properties: [
            {
                displayName: 'Code',
                name: 'code',
                type: 'string',
                default: '',
                required: true,
                placeholder: 'Secret key string',
                description: 'AES key used for decryption (UTF-8 string)',
            },
            {
                displayName: 'Data',
                name: 'data',
                type: 'string',
                typeOptions: {
                    rows: 4,
                },
                default: '',
                required: true,
                placeholder: 'Base64 encrypted data',
                description: 'Base64-encoded ciphertext to decrypt',
            },
        ],
    };

    async execute(this: IExecuteFunctions): Promise<INodeExecutionData[][]> {
        const items = this.getInputData();

        for (let itemIndex = 0; itemIndex < items.length; itemIndex++) {
            try {
                const code = this.getNodeParameter('code', itemIndex, '') as string;
                const data = this.getNodeParameter('data', itemIndex, '') as string;

                if (!code || !data) {
                    throw new NodeOperationError(this.getNode(), 'Parameters "code" and "data" are required.', { itemIndex });
                }

                // Perform AES-ECB decryption with PKCS7 padding as in decode.js
                const parsedKey = CryptoJS.enc.Utf8.parse(code);
                const decrypted = CryptoJS.AES.decrypt(data, parsedKey, {
                    mode: CryptoJS.mode.ECB,
                    padding: CryptoJS.pad.Pkcs7,
                });
                const decryptedText = decrypted.toString(CryptoJS.enc.Utf8);

                // Mirror decode.js which returns JSON.stringify of the text
                const jsonStringified = JSON.stringify(decryptedText);

                const item = items[itemIndex];
                item.json.decrypted = decryptedText;
                item.json.decryptedJsonString = jsonStringified;

                // Try to parse JSON if possible without failing the node
                try {
                    if (decryptedText) {
                        item.json.decryptedParsed = JSON.parse(decryptedText);
                    }
                } catch (_ignore) {
                    // not JSON; ignore
                }
            } catch (error) {
                if (this.continueOnFail()) {
                    const errMsg = error instanceof Error ? error.message : String(error);
                    items[itemIndex] = {
                        json: { error: errMsg },
                        pairedItem: itemIndex,
                    };
                    continue;
                }
                if ((error as any).context) {
                    (error as any).context.itemIndex = itemIndex;
                    throw error;
                }
                throw new NodeOperationError(this.getNode(), error as Error, { itemIndex });
            }
        }

        return [items];
    }
}
