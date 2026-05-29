var dataFetched = false;

/**
 * Sanitize an HTML string by removing executable content before it is
 * inserted into the DOM via innerHTML. This neutralizes reflected XSS
 * payloads (script tags, inline event handlers, and javascript: URIs)
 * that may be returned by the server.
 */
function sanitizeHtml(html) {
    if (html == null) {
        return "";
    }
    var parser;
    try {
        parser = new DOMParser();
    } catch (e) {
        // Older browsers without DOMParser: fall back to text-only output.
        var fallback = document.createElement("div");
        fallback.appendChild(document.createTextNode(String(html)));
        return fallback.innerHTML;
    }
    var doc = parser.parseFromString(String(html), "text/html");

    // Strip elements that can execute scripts.
    var dangerousSelectors = "script, iframe, object, embed, link, meta, base, style";
    var dangerous = doc.querySelectorAll(dangerousSelectors);
    for (var i = 0; i < dangerous.length; i++) {
        dangerous[i].parentNode.removeChild(dangerous[i]);
    }

    // Strip inline event handler attributes and javascript:/data: URIs.
    var all = doc.body.querySelectorAll("*");
    for (var j = 0; j < all.length; j++) {
        var attrs = all[j].attributes;
        for (var k = attrs.length - 1; k >= 0; k--) {
            var name = attrs[k].name;
            var value = attrs[k].value || "";
            var lowerName = name.toLowerCase();
            var lowerValue = value.replace(/[\s\u0000-\u001f]+/g, "").toLowerCase();
            if (lowerName.indexOf("on") === 0 ||
                lowerValue.indexOf("javascript:") === 0 ||
                lowerValue.indexOf("vbscript:") === 0 ||
                (lowerName === "src" && lowerValue.indexOf("data:") === 0) ||
                (lowerName === "href" && lowerValue.indexOf("data:") === 0)) {
                all[j].removeAttribute(name);
            }
        }
    }

    return doc.body.innerHTML;
}

function selectUser(){

		var newEmployeeID = document.getElementById("UserSelect").options[document.getElementById("UserSelect").selectedIndex].value;

	    if (navigator.userAgent.indexOf("MSIE ") == -1)
    {
			document.getElementById("employeeRecord").innerHTML = document.getElementById(newEmployeeID).innerHTML;
    }
    else
    {
    		//IE is a buggy ....

		var TR = document.createElement("tr");
    	var TD0 = document.createElement("td");
    	var TD1 = document.createElement("td");
    	var TD2 = document.createElement("td");
    	var TD3 = document.createElement("td");
    	var TD4 = document.createElement("td");
    	
    	var text0 = document.createTextNode(document.getElementById(newEmployeeID).childNodes[0].firstChild.nodeValue);
    	var text1 = document.createTextNode(document.getElementById(newEmployeeID).childNodes[1].firstChild.nodeValue);
    	var text2 = document.createTextNode(document.getElementById(newEmployeeID).childNodes[2].firstChild.nodeValue);
    	var text3 = document.createTextNode(document.getElementById(newEmployeeID).childNodes[3].firstChild.nodeValue);
    	var text4 = document.createTextNode(document.getElementById(newEmployeeID).childNodes[4].firstChild.nodeValue);

    	TD0.appendChild(text0);
    	TD1.appendChild(text1);
    	TD2.appendChild(text2);
    	TD3.appendChild(text3);
    	TD4.appendChild(text4);
    	
    	TR.appendChild(TD0);
    	TR.appendChild(TD1);
    	TR.appendChild(TD2);
    	TR.appendChild(TD3);
    	TR.appendChild(TD4);
    	
    	document.getElementById("employeeRecord").appendChild(TR);    	
    }   
    
}


function fetchUserData(){
	if(!dataFetched){
		dataFetched = true;		
		ajaxFunction(document.getElementById("userID").value);
	}
}





function ajaxFunction(userId)
  {
         
	var xmlHttp;
  try
    {

    // Firefox, Opera 8.0+, Safari
    xmlHttp=new XMLHttpRequest();

    }
  catch (e)
    {
 
    // Internet Explorer
    try
      {
      xmlHttp=new ActiveXObject("Msxml2.XMLHTTP");
      }
    catch (e)
      {
      try
        {
       
        xmlHttp=new ActiveXObject("Microsoft.XMLHTTP");
        }
      catch (e)
        {
        alert("Your browser does not support AJAX!");
        return false;
        }
      }
    }
    xmlHttp.onreadystatechange=function()
      {
      var result = xmlHttp.responseText;

      if(xmlHttp.readyState==4)
        {
        	//We need to do this because IE is buggy
        	var newdiv = document.createElement("div");
        	// Sanitize the server response before assigning to innerHTML to
        	// prevent reflected/stored XSS via the userID parameter (CWE-79).
        	newdiv.innerHTML = sanitizeHtml(result);
        	var container = document.getElementById("hiddenEmployeeRecords");
        	container.appendChild(newdiv);
        }
      }
    xmlHttp.open("GET","lessons/Ajax/clientSideFiltering.jsp?userId=" + userId,true);
    xmlHttp.send(null);
  }